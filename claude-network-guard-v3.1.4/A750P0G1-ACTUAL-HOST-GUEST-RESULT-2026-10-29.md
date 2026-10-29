# A750P0G1 — Actual HOST/Guest read-only GUID collision preflight

**2026-10-29 JST. ACTUAL OPERATOR-RUN COMPLETED. Read-only preflight passed; production remains NO-GO.**

## Exact execution result

The operator ran the pinned HOST launcher after verifying the GitHub blob, file size and SHA-256. The launcher reported:

- `A750P0G1_VERIFIED_HOST_LAUNCHER=True`
- `A750P0G1_HOST_PREFLIGHT_PASSED=True`
- `A750P0G1_FINAL_HOST_GUARD_PASSED=True`
- `A750P0G1_PREFLIGHT_COMPLETED=True`
- `A750P0G1_PRODUCTION_NO_GO=True`

Guest reported Windows build `26300`, computer name `DESKTOP-PKUS0NG`, UTC `2026-10-29T10:00:24.1401839Z`, local time `2026-10-29T18:00:24.1520820+08:00`, and timezone `China Standard Time`. Guest physical NIC count was `0`.

## Snapshot and executable identities

| Field | Observed value |
|---|---|
| Snapshot 1 SHA-256 | `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579` |
| Snapshot 2 SHA-256 | `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48` |
| Each snapshot size | 1,782,883 bytes |
| Target Probe SHA-256 | `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` |
| Non-target Probe SHA-256 | `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE` |
| Hashes reverified after analysis | `true` |

The snapshot hashes differ; equal byte lengths do not mean byte-identical snapshots. This preflight only searches the exact hash-verified snapshot buffers for the six proposed GUID strings.

## GUID collision results

All six candidate GUIDs had zero occurrences in both snapshots:

| Object | Proposed GUID | Snapshot 1 | Snapshot 2 |
|---|---|---:|---:|
| Provider | `A7503220-7A32-4D00-8000-000000000001` | 0 | 0 |
| Sublayer | `A7503220-7A32-4D00-8000-000000000002` | 0 | 0 |
| FilterV4Address | `A7503220-7A32-4D00-8000-000000000011` | 0 | 0 |
| FilterV4Port | `A7503220-7A32-4D00-8000-000000000012` | 0 | 0 |
| FilterV4Protocol | `A7503220-7A32-4D00-8000-000000000013` | 0 | 0 |
| FilterV6 | `A7503220-7A32-4D00-8000-000000000014` | 0 | 0 |

`ProposedGuidCount=6`, `CollisionResultCount=6`, and `AllProposedGuidsAbsentFromBothSnapshots=true`.

## Safety invariants observed

- Original failure evidence preserved.
- WFP engine opened: `false`.
- WFP policy writes: `0`.
- WFP option writes: `0`.
- Network probes: `0`.
- Guest files changed: `0`.
- Host/Guest isolation unchanged: `true`.
- Final HOST guard passed: `true`.

The `libpng warning: iCCP: known incorrect sRGB profile` appeared before the JSON result; the script continued and all final success markers were emitted. The log does not indicate that this warning affected the preflight result.

## Interpretation and next safe work

This is actual HOST/Guest evidence that the six proposed GUID strings were absent from the two pinned historical snapshots at the time of this run. It does **not** prove collision absence in a fresh live WFP inventory immediately before a future write, and it does not authorize any write.

This preflight result is now linked from the P0 evidence packet. A separately named corrected-candidate source draft has been authored and statically reviewed; see [candidate source review](A750P0-CORRECTED-CANDIDATE-SOURCE-REVIEW-2026-10-29.md). Its default read-only configuration passed compile-only CI, but writer mode remains compile-blocked. Remaining repository-only work is the complete three-phase target/non-target/recovered matrix, identity-specific output/error validation, unified failure-path close/absence evidence, a bounded read-only event-availability observer, and an independent hard-deadline design. Preserve the authorization manifest unchanged. No active WFP writer, option change, network probe, Guest mutation, or active experiment is authorized by this result.

**Status:** `ACTUAL_P0G1_HOST_GUEST_PREFLIGHT_PASS=True`; `SIX_PROPOSED_GUIDS_ABSENT_FROM_TWO_PINNED_SNAPSHOTS=True`; `NO_WFP_OR_NETWORK_MUTATION=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
