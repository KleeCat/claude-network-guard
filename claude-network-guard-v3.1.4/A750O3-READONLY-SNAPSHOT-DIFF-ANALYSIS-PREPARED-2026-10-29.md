# A.7.50O3 — Analyze existing WFP state snapshots without exporting raw XML

**2026-10-29 JST. PREPARED / NOT RUN.** A.7.50O2 did create two snapshots and completed its final HOST/Guest isolation guard, but it aborted the overall check because the original counters found zero elements named `filter`, `provider`, `sublayer`, or `callout`. The two raw snapshot hashes differ, while sizes match and `netevents` option fingerprints remained stable. This O3 stage does not capture new state; it reads only the two already-existing Guest-local snapshots and returns a sanitized diff.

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
- Git blob SHA-1: `b07c4610841d15be3f3edd87b87a89eb03510c0b`
- SHA-256: `16C148B02C4376826968ACDAF63DFFCF7484EE0A04B611C6DD55DFDF03246F51`
- File size: 14,526 bytes.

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

**Status:** `A750O2_XML_FRAGMENT_SCAN_PASS=True`; `A750O2_STATE_HASHES_DIFFER=True`; `A750O2_OLD_COUNTER_SCHEMA_INVALID=True`; `A750O3_PINNED_SCRIPT_PREPARED=True`; `A750O3_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
