# A.7.50O31 — Path-aware, privacy-preserving diff of existing WFP state snapshots

**2026-10-29 JST. PREPARED / NOT RUN.** This follow-up is based on the actual A.7.50O3 run. It reads only the two already-captured Guest-local XML snapshots, which are pinned by SHA-256 and byte length. It does not run `netsh wfp show state` again and does not write WFP policy/options, probe networking, change VM configuration, or touch the original lab.

## 1. Actual A.7.50O3 result

- Snapshot 1: 1,782,883 bytes; raw SHA-256 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2: 1,782,883 bytes; raw SHA-256 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.
- Raw hashes differ; structure SHA-256 matches: `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`.
- Both have 37,201 XML elements and identical collection item counts: 498 filters, 13 providers, 335 provider contexts, 99 layers, 90 callouts, 22 sublayers.
- Leaf value differences were reported only for `processid`, `sessionkey`, and `timestamp`: 2 changed value occurrences each; value counts were 10, 16, and 1 respectively. No attribute-value changes were reported.
- `netevents` option fingerprint matched the A.7.50O2 value: `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`.
- Guest physical NIC count 0; raw XML and values stayed Guest-local; no WFP policy/option writes or network probes; original A.7.50O failure directory preserved; final HOST isolation guard passed.

### Interpretation limit

Matching XML structure/counts plus differences in three value tags is consistent with volatile runtime metadata, but the previous O3 diff grouped by tag name only. It did not establish which WFP object path owns those values, and therefore it did **not** prove that all policy data was unchanged. O31 adds element-name ancestor paths to the comparison keys so the changed `processid`, `sessionkey`, and `timestamp` values can be attributed to a structural location without exporting raw values.

## 2. Pinned O31 script

- [`wfp_lab/A750O31-HOST-READONLY-SNAPSHOT-PATH-DIFF.ps1`](wfp_lab/A750O31-HOST-READONLY-SNAPSHOT-PATH-DIFF.ps1)
- Git blob SHA-1: `17b484da827234bc0fe2d93db861d6fe8ed9f441`
- UTF-8 file SHA-256: `934FB8F74D1818B6C94420A9970BB550816A645A72875766A3901EC8BECC146A`
- File size: 15,189 bytes.

## 3. O31 behavior and safeguards

- HOST verifies the exact disposable VM UUID, current differencing disk, zero VM NICs, empty DVD, exact baseline checkpoint, original `CNG-WFP-Lab` Off, original checkpoint ID and zero connected switches before and after.
- Guest verifies Windows 11 Build 26300 / expected Hyper-V VM identity, zero physical NICs, both original O2 snapshot hashes and lengths, and existence of the original O failure evidence directory.
- Leaf-value hash keys are full XML element-name paths such as `.../processid`, not just the leaf tag. Attribute-value keys are full element-name paths plus `@attributeName`. These paths contain schema element/attribute names only; they never include values.
- The script emits at most 20 changed path summaries with counts, never raw XML, leaf text, attribute values, IDs, GUIDs, app paths, or user paths. Raw values are hashed in Guest memory only.
- It uses the same XML fragment parser and the exact O2 snapshot files. It does not create a new snapshot or overwrite/delete any existing evidence.
- Final HOST guard runs in `finally`, even if the Guest analysis fails. The script contains no WFP write APIs, no `netsh wfp set options`, no `netsh wfp capture`, no network probes, and no VM configuration mutation.

## 4. Expected markers (not yet observed)

```text
A750O31_VERIFIED_HOST_LAUNCHER=True
A750O31_HOST_PREFLIGHT_PASSED=True
A750O31_PATH_AWARE_SNAPSHOT_DIFF_BEGIN
A750O31_PATH_AWARE_SNAPSHOT_DIFF_END
A750O31_NO_WFP_POLICY_OR_OPTION_WRITES=True
A750O31_NO_NETWORK_PROBES=True
A750O31_RAW_XML_AND_RAW_VALUES_REMAIN_GUEST_ONLY=True
A750O31_HOST_GUEST_ISOLATION_UNCHANGED=True
A750O31_FINAL_HOST_GUARD_PASSED=True
A750O31_PATH_AWARE_DIFF_COMPLETED=True
A750O31_PRODUCTION_NO_GO=True
```

**Status:** `A750O3_ACTUAL_DIFF_COMPLETED=True`; `A750O3_STRUCTURE_AND_COUNTS_EQUAL=True`; `A750O3_RAW_HASHES_DIFFER=True`; `A750O3_CHANGED_LEAF_TAGS=processid,sessionkey,timestamp`; `A750O31_SCRIPT_PINNED=True`; `A750O31_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
