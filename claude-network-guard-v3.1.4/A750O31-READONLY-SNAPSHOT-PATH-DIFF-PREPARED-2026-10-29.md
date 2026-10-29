## Latest follow-up: O321 actual PASS

O32 first failed closed because its root-only path matching returned filters=0 and callouts=0. O321 corrected the item detection rule and was then actually run. All six expected counts matched and all six canonical item-hash multisets were equal (filters 498, providers 13, providercontexts 335, layers 99, callouts 90, sublayers 22; changed occurrences=0 for every section). Final HOST guard passed; no WFP writes or probes. See [O321 actual result](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md). Authorization remains NOT_GRANTED; production NO-GO.

---

# A.7.50O31 — ACTUAL PASS: path-aware diff of existing WFP state snapshots

**2026-10-29 JST. ACTUAL EXECUTION COMPLETED.** The user ran the pinned O31 script; both existing snapshots matched their pinned hashes and lengths, the path-aware diff completed, and the final HOST guard passed. This is a read-only evidence result, not WFP runtime behavior proof.

## Actual O31 readback

- Snapshot 1: 1,782,883 bytes; raw SHA-256 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2: 1,782,883 bytes; raw SHA-256 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.
- Both structure hashes: `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`; 37,201 XML elements in each.
- Collection counts match: filters 498; providers 13; providercontexts 335; layers 99; callouts 90; sublayers 22.
- Exact changed leaf paths: `wfpstate/sessions/item/processid`, `wfpstate/sessions/item/sessionkey`, `wfpstate/timestamp`. Each path reports 2 changed value occurrences. `processid` and `sessionkey` each had 10 values per snapshot; `timestamp` had 1 value per snapshot.
- Attribute-value path changes: 0.
- Current `netevents` option fingerprint matches O2: `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`.
- Guest physical NICs=0; raw XML and values remained Guest-local; original A.7.50O failure directory exists; no WFP policy/option writes or network probes; final HOST guard passed.

## Interpretation

The observed differences are confined to the Guest sessions collection's process ID/session key values and the root capture timestamp. Structure, section counts, and attribute values remain the same. This is consistent with volatile session/capture metadata. To strengthen the policy-state comparison beyond path-level grouping, A.7.50O32 is prepared to compare canonical content hashes of each item in the filters/providers/providercontexts/layers/callouts/sublayers collections, without exporting raw values or recapturing state.

Next: [A.7.50O32 per-policy-object comparison plan](A750O32-POLICY-OBJECT-MULTISET-DIFF-PREPARED-2026-10-29.md) and [pinned script](wfp_lab/A750O32-HOST-READONLY-POLICY-OBJECT-DIFF.ps1).

**Actual status:** `A750O31_PATH_AWARE_DIFF_COMPLETED=True`; `A750O31_STRUCTURE_HASHES_EQUAL=True`; `A750O31_ELEMENT_COUNTS_EQUAL=True`; `A750O31_CHANGED_PATHS=processid,sessionkey,timestamp`; `A750O31_ATTRIBUTE_VALUE_PATH_CHANGES=0`; `A750O31_FINAL_HOST_GUARD_PASSED=True`; `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O321_FINAL_HOST_GUARD_PASSED=True`; `A750O322_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.

---

## Historical script preparation details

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


