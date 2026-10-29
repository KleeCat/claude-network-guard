# Latest follow-up: O322 actual aggregate digest PASS

O322 was subsequently executed against the same two snapshots. All six per-section canonical digests matched, and the aggregate digest matched across both snapshots: `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`. Full evidence: [O322 actual result](A750O322-CANONICAL-POLICY-STATE-DIGEST-RESULT-2026-10-29.md). The digest is a six-policy-collection-plus-netevents fingerprint, not a full WFP-state hash. The approval manifest remains `NOT_GRANTED`; next safe action is [P0G1 read-only GUID collision preflight](wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1), with the case-scope draft at [P0 scope/schema draft](A750P0-CASE-SCOPE-AND-OBJECT-SCHEMA-DRAFT-2026-10-29.md).

---

# A.7.50O321 — ACTUAL PASS: canonical per-object comparison of existing WFP snapshots

**2026-10-29 JST. ACTUAL USER-RUN COMPLETED.** The pinned script was executed in the disposable offline Guest. Expected collection counts matched, all six canonical item-hash multisets matched, and the final HOST/Guest isolation guard passed. This closes the two-snapshot read-only policy-object consistency check; it does not authorize or prove active-filter behavior.

## Actual O321 readback

- Guest Windows build: `26300`; Guest physical NICs: `0`.
- Snapshot 1 SHA-256: `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2 SHA-256: `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.
- Both snapshots: `1,782,883` bytes; lengths equal.

| Collection | Snapshot 1 | Snapshot 2 | Changed item-hash occurrences | Result |
|---|---:|---:|---:|---|
| `filters` | 498 | 498 | 0 | PASS |
| `providers` | 13 | 13 | 0 | PASS |
| `providercontexts` | 335 | 335 | 0 | PASS |
| `layers` | 99 | 99 | 0 | PASS |
| `callouts` | 90 | 90 | 0 | PASS |
| `sublayers` | 22 | 22 | 0 | PASS |

- `ExpectedCollectionCountsMatchA750O3=True`; `AllPolicyCollectionItemMultisetsEqual=True`.
- Current `netevents` option fingerprint: `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`; matches O2.
- Original A.7.50O failure directory exists; raw XML and item values were not exported; WFP policy writes=0; WFP option writes=0; network probes=0.
- `A750O321_HOST_GUEST_ISOLATION_UNCHANGED=True`; `A750O321_FINAL_HOST_GUARD_PASSED=True`.

## Interpretation and boundary

The canonical content-hash multisets of the six listed policy-object collections are identical between these two snapshots. Combined with O31, the raw snapshot hash difference is localized to the sessions collection's `processid`/`sessionkey` values and the root timestamp. This is strong evidence that the observed difference between these two captures is runtime session/capture metadata rather than a change in the six compared policy-object collections.

This is not evidence that a filter has been installed, that a target connection was blocked by WFP, that a non-target was allowed under active filters, that recovery succeeded after a dynamic session, or that production traffic cannot leak. No WFP writer has been compiled or run as part of O321.

## Pinned script identity

- Script: [`wfp_lab/A750O321-HOST-READONLY-POLICY-OBJECT-DIFF.ps1`](wfp_lab/A750O321-HOST-READONLY-POLICY-OBJECT-DIFF.ps1)
- Git blob SHA-1: `c3f51341070ae2c1d4894c44a0f0c0e3490138b6`
- SHA-256: `CD6180B1C4B8921D35CC98A4F6C5CEC315FDAAD0D3D81C8A6CE89238F2D08065`
- Size: `13,750` bytes.

**Actual status:** `A750O321_EXPECTED_COLLECTION_COUNTS_MATCH=True`; `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O321_NO_WFP_POLICY_OR_OPTION_WRITES=True`; `A750O321_NO_NETWORK_PROBES=True`; `A750O321_FINAL_HOST_GUARD_PASSED=True`; `READONLY_TWO_SNAPSHOT_POLICY_OBJECT_CONSISTENCY=PASS`; `A750O322_WINDOWS_EXECUTION_NOT_RUN=True`; `P0_REVIEW_PACKET_PREPARED=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.

Next safe steps: [O322 canonical baseline digest](A750O322-CANONICAL-POLICY-STATE-DIGEST-PREPARED-2026-10-29.md) and [P0 pre-write review packet](A750P0-PREWRITE-REVIEW-PACKET-2026-10-29.md). The manifest remains unchanged and unauthorized.

---

## Historical preparation notes

# A.7.50O32 failure and A.7.50O321 recovery

**Actual A.7.50O32 execution failed closed.** Do not interpret it as a policy-object equality pass.

## Actual output

- Guest build 26300; Guest physical NIC count 0.
- The two pinned snapshots matched their known SHA-256 and byte length.
- `providers`: 13 items per snapshot; changed item-hash occurrences 0.
- `providercontexts`: 335 items per snapshot; changed item-hash occurrences 0.
- `layers`: 99 items per snapshot; changed item-hash occurrences 0.
- `sublayers`: 22 items per snapshot; changed item-hash occurrences 0.
- `filters` and `callouts` were both incorrectly counted as 0, despite A.7.50O3 having independently counted 498 filter items and 90 callout items.
- `ExpectedCollectionCountsMatchA750O3=False`; the script correctly aborted final Guest verification. The final HOST/Guest isolation guard passed.
- The netevents option fingerprint matched O2. No WFP policy/option writes or network probes occurred. Original A.7.50O failure evidence still exists.

## Root cause

O32 required the collection's parent path to match `wfpstate/filters` or `wfpstate/callouts` exactly. This assumed those collections are direct children of the root. A.7.50O3 counted `<item>` elements by the immediate parent element's local name and reported 498 filters and 90 callouts. The corrected stage must use that same immediate-parent-name rule, not a root-only path rule.

## Required recovery

Prepare a new immutable script (A.7.50O321) that:

1. Reads only the two existing Guest-local XML files, pinned to their exact SHA-256 and byte size; no new `netsh wfp show state` capture.
2. Recognizes an `item` as belonging to a collection when its immediate parent's local name equals one of `filters`, `providers`, `providercontexts`, `layers`, `callouts`, `sublayers`, matching the verified O3 counting rule.
3. Fails closed unless the counts match filters=498, providers=13, providercontexts=335, layers=99, callouts=90, sublayers=22 for both snapshots.
4. Computes per-item canonical hashes and compares multisets, while keeping raw XML, raw values and per-item hashes inside the Guest.
5. Checks the same `netevents` option fingerprint and preserves the original failure evidence directory.
6. Performs no WFP policy/option writes, network probes, or VM configuration mutations, and runs the final HOST isolation guard from `finally`.

**Current gate:** `A750O32_ANALYSIS_ABORTED_EXPECTED_COUNTS=False`; `A750O32_FILTERS_COUNT_INVALID=True`; `A750O32_CALLOUTS_COUNT_INVALID=True`; `A750O32_FINAL_HOST_GUARD_PASSED=True`; `A750O321_SCRIPT_PREPARATION_REQUIRED=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
