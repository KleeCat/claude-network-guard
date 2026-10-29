## Latest follow-up: O321 actual PASS

O32 failed closed due to nested filters/callouts being missed. The corrected O321 script was subsequently run and all six policy-object collection counts matched; each canonical item-hash multiset had zero changed occurrences. Exact actual results are in [O321 record](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md). No new WFP capture, writes or network probes; final HOST guard passed. Authorization remains NOT_GRANTED; production NO-GO.

---

## Follow-up: A.7.50O31 actual PASS; A.7.50O32 next

A.7.50O31 subsequently completed and passed the final HOST guard. Path-level differences are limited to `wfpstate/sessions/item/processid`, `wfpstate/sessions/item/sessionkey`, and `wfpstate/timestamp` (two changed occurrences each); attribute-value path changes=0. Structure hash and all six collection counts match. See [O31 actual result](A750O31-READONLY-SNAPSHOT-PATH-DIFF-PREPARED-2026-10-29.md).

The remaining read-only check is [A.7.50O32](A750O32-POLICY-OBJECT-MULTISET-DIFF-PREPARED-2026-10-29.md), which compares canonical item-content hash multisets for the six core policy collections from the same existing snapshots. It does not recapture WFP state. Authorization remains `NOT_GRANTED`; production NO-GO.

---
## A.7.50O3 ACTUAL PASS — structure stable, three leaf tags differ

Actual user execution completed the existing-snapshot diff and final HOST guard. Both XML files are 1,782,883 bytes. Snapshot 1 SHA-256 is `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`; snapshot 2 SHA-256 is `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`. Raw hashes differ, but both structure hashes equal `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`, both have 37,201 XML elements, and section counts match: 498 filters, 13 providers, 335 providercontexts, 99 layers, 90 callouts, 22 sublayers.

Only leaf tags `processid`, `sessionkey`, and `timestamp` differed in the prior tag-only comparison (2 changed value occurrences each); attribute values showed no changes. The `netevents` option fingerprint remained `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`. Guest NICs=0; no WFP writes/options writes/network probes; original failure directory preserved; final HOST/Guest isolation guard passed.

Matching structure/counts and these three tag-level differences are consistent with volatile runtime metadata, but the O3 tag-only grouping does not identify the owning object paths and is **not proof that policy values are unchanged**. The next read-only step is [A.7.50O31 path-aware diff](A750O31-READONLY-SNAPSHOT-PATH-DIFF-PREPARED-2026-10-29.md), which uses the same pinned snapshots and returns only XML tag-name paths and counts.

**Actual status:** `A750O3_EXISTING_SNAPSHOT_DIFF_ANALYSIS_COMPLETED=True`; `A750O3_STRUCTURE_HASHES_EQUAL=True`; `A750O3_ELEMENT_COUNTS_EQUAL=True`; `A750O3_RAW_STATE_HASHES_EQUAL=False`; `A750O3_FINAL_HOST_GUARD_PASSED=True`; `A750O31_SCRIPT_PINNED=True`; `A750O31_PATH_AWARE_DIFF_COMPLETED=True`; `A750O31_FINAL_HOST_GUARD_PASSED=True`; `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O321_FINAL_HOST_GUARD_PASSED=True`; `A750O322_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.

---

# A.7.50O3 — Historical implementation notes (actual run is recorded above)

**Historical preparation description; superseded by the actual O3 result at the top of this file.** O3 was subsequently run successfully against the existing snapshots. Its tag-only summary is now followed by the path-aware O31 stage.

## Actual A.7.50O2 readback

- Snapshot 1: `wfpstate-01.xml`, 1,782,883 bytes, SHA-256 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2: `wfpstate-02.xml`, 1,782,883 bytes, SHA-256 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.
- `FragmentScansSucceeded=true`, but old element-name counters were all zero. That is a counting-schema defect, not evidence that WFP has no filters.
- `netevents` option output fingerprint before and after A.7.50O2 matched: `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`.
- Guest physical NIC count 0; final HOST/Guest isolation guard passed; no WFP policy/option writes and no network probes by O2.

## Why the old counters were wrong

The WFP state schema represents many objects as `<item>` records inside collections, for example `<layers><item><layer>…</layer><filters><item><filterKey>…</filterKey>…`. It does not require literal element names `<filter>`, `<provider>`, `<sublayer>`, and `<callout>` for those objects. Microsoft documentation and examples show this collection/item structure ([Microsoft Learn troubleshooting example](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/troubleshooting-uwp-firewall); [WFP state example](https://learn.microsoft.com/en-us/answers/questions/5872306/wfp-evaluation-order-with-same-weight)). Therefore, O3 counts `item` elements by their direct parent collection (`layers`, `filters`, `providers`, `sublayers`, `callouts`, `providercontexts`) and also reports overall element counts.

## Pinned O3 script

- [`wfp_lab/A750O3-HOST-READONLY-SNAPSHOT-DIFF-ANALYSIS.ps1`](wfp_lab/A750O3-HOST-READONLY-SNAPSHOT-DIFF-ANALYSIS.ps1)
- Git blob SHA-1: `2f1dffee4cc5be3542854bf1de080bc30b1f457c`
- SHA-256: `C46EE395E5638FFB07DFEA931A0C0F4AA298725B8D3ABADBF59A960425FE74CC`
- File size: 14,888 bytes.

## O3 behavior and privacy boundary

- HOST guards exact VM UUID, active AVHDX, zero VM NICs, empty DVD, exact baseline checkpoint, original `CNG-WFP-Lab` Off, original checkpoint ID, and no connected switch before and after.
- Guest checks the expected VM identity/build and zero physical NICs, and pins both existing O2 snapshot files by their actual SHA-256 and byte size before analysis.
- O3 does not run `netsh wfp show state` again. It reads existing files only and reads `netsh wfp show options optionsfor=netevents` once to compare the current output fingerprint with O2's observed value.
- It computes a structural fingerprint from element names/depth/attribute names, element counts, and SHA-256 hashes of leaf text and attribute values. It compares these values internally but emits only tag/attribute names and counts of changed values. No raw XML, raw leaf values, attribute values, filter IDs, GUIDs, app paths, or user paths are exported.
- It uses `XmlReader` fragment mode, forbids DTD processing, keeps raw snapshots inside `%LOCALAPPDATA%\CNG-A750O2-WfpStateStability-20261029`, and does not overwrite or delete the original failed A.7.50O directory.
- No WFP policy or option writes, filter enumeration APIs, network probes, VM configuration changes, or writer compilation/execution are present.

## Expected markers (not yet observed)

```text
A750O3_VERIFIED_HOST_LAUNCHER=True
A750O3_HOST_PREFLIGHT_PASSED=True
A750O3_SANITIZED_SNAPSHOT_DIFF_BEGIN
A750O3_SANITIZED_SNAPSHOT_DIFF_END
A750O3_HOST_GUEST_ISOLATION_UNCHANGED=True
A750O3_NO_WFP_POLICY_OR_OPTION_WRITES=True
A750O3_NO_NETWORK_PROBES=True
A750O3_RAW_XML_AND_RAW_VALUES_REMAIN_GUEST_ONLY=True
A750O3_STRUCTURE_HASHES_EQUAL=True|False
A750O3_ELEMENT_COUNTS_EQUAL=True|False
A750O3_NETEVENTS_OPTION_MATCHES_A750O2=True|False
A750O3_EXISTING_SNAPSHOT_DIFF_ANALYSIS_COMPLETED=True
A750O3_PRODUCTION_NO_GO=True
```

The hashes differing is not itself a failure of O3; the purpose is to identify which element/attribute names have changed values, without exporting those values. If structure or section counts are not sensible, or if any pinned snapshot hashes differ, O3 stops and no state is rewritten.

**Historical status corrected by the actual run above:** `A750O2_XML_FRAGMENT_SCAN_PASS=True`; `A750O2_STATE_HASHES_DIFFER=True`; `A750O2_OLD_COUNTER_SCHEMA_INVALID=True`; `A750O3_EXISTING_SNAPSHOT_DIFF_ANALYSIS_COMPLETED=True`; `A750O3_FINAL_HOST_GUARD_PASSED=True`; `A750O31_PATH_AWARE_DIFF_COMPLETED=True`; `A750O31_FINAL_HOST_GUARD_PASSED=True`; `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O321_FINAL_HOST_GUARD_PASSED=True`; `A750O322_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
