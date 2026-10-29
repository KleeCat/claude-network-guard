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
