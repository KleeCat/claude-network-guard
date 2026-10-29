## Latest status: O321 actual PASS — six collection multisets equal

O32 returned filters=0 and callouts=0 and correctly failed its expected-count guard. O321 corrected the parser and was actually run. It verified filters 498, providers 13, providercontexts 335, layers 99, callouts 90, sublayers 22, with zero changed item-hash occurrences in all six collections. Final HOST guard passed, the netevents option fingerprint matched O2, no WFP writes/options writes or network probes occurred, and original failure evidence remains. See [O321 actual result](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md). Authorization remains `NOT_GRANTED`; production NO-GO.

---

## A.7.50O31 actual PASS; A.7.50O32 per-policy-object comparison prepared

A.7.50O3 and O31 completed against the same two Guest-local snapshots and passed the final HOST guard. O31 located the only path-level value differences at `wfpstate/sessions/item/processid`, `wfpstate/sessions/item/sessionkey`, and `wfpstate/timestamp`, two changed occurrences each; attribute-value path changes=0. Both snapshots have the same structure hash (`BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`), 37,201 elements, and collection counts (filters 498; providers 13; providercontexts 335; layers 99; callouts 90; sublayers 22). Raw hashes differ, while `netevents` option fingerprint is stable. No WFP writes/options writes/network probes; Guest physical NIC=0; original failure evidence preserved.

O31 supports the dynamic session/capture metadata explanation but does not by itself prove every policy object is unchanged. [A.7.50O32 plan](A750O32-POLICY-OBJECT-MULTISET-DIFF-PREPARED-2026-10-29.md) and [pinned script](wfp_lab/A750O32-HOST-READONLY-POLICY-OBJECT-DIFF.ps1) compare canonical item-content hash multisets for the six core policy collections, without recapturing state or exporting raw values.

---

# A.7.50O2 — Read-only WFP state snapshot recovery after multi-root XML failure

**2026-10-29 JST. Actual A.7.50O2 execution completed both state captures and its final HOST/Guest isolation guard, but the overall diagnostic aborted because the object counters were incorrectly defined and returned zero. The two snapshots and the original A.7.50O failure evidence are preserved. A.7.50O3 is prepared to analyze the existing snapshots without another capture. No WFP writes, no option changes, no network probes. Authorization remains NOT_GRANTED; production NO-GO.**

## Actual A.7.50O2 result

- Snapshot 1: 1,782,883 bytes; SHA-256 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2: 1,782,883 bytes; SHA-256 `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.
- Raw hashes differ. Fragment scans succeeded, but old counters for literal `filter`, `provider`, `sublayer`, and `callout` element names were all zero. These zeros are not evidence of an empty WFP state; the counter schema was wrong.
- `netevents` option fingerprint before and after remained `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`.
- Final HOST/Guest isolation guard passed; zero Guest physical NICs; no WFP policy/option writes or network probes.
- The original failure directory and O2 snapshots remain untouched. Do not rerun the O2 capture script.

## 1. Actual first-run failure and recovery handling

Actual user transcript:

```text
A750O_VERIFIED_HOST_LAUNCHER=True
A750O_HOST_PREFLIGHT_PASSED=True
System.Xml.XmlDocument.Load failed: multiple root elements, line 48194, position 2
A750O_ABORT_READONLY_STATE_CHECK_FAILED_NO_RETRY
```

The failure occurred in the XML parser call `XmlDocument.Load($file)`, not in a WFP write command. The first script used `netsh wfp show state file=...` to create a Guest-local XML state export and then incorrectly assumed that output is a single-root XML document. The parser error means the actual file has more than one top-level element, which `XmlDocument.Load` in document mode rejects. The HOST preflight passed. The first script did not complete the second-snapshot comparison or final HOST guard, so **do not claim A.7.50O passed**.

The old evidence directory `%LOCALAPPDATA%\CNG-A750O-WfpStateStability` is deliberately retained. Do not delete it, overwrite it, or rerun the original A.7.50O launcher. It may contain the first `wfpstate-01.xml`; that raw file can include sensitive WFP/IPsec configuration and must stay in the Guest.

## 2. Corrected immutable script

- [`wfp_lab/A750O2-HOST-READONLY-WFP-STATE-STABILITY.ps1`](wfp_lab/A750O2-HOST-READONLY-WFP-STATE-STABILITY.ps1)
- Git blob SHA-1: `af3e88c4eb77806355248d2d35a9b8811109432c`
- Raw UTF-8 SHA-256: `55B3220FCA8CCFE9D1605A08CA2854686CAA5A0D6A45CE07DC42F7A6D1DEFC5A`
- File size: 10,057 bytes.

The fix changes XML inspection to `System.Xml.XmlReader` with `ConformanceLevel.Fragment`, which permits multiple top-level XML elements. It scans elements without rewriting the file, hashing original raw bytes before the scan. A scan exception is converted to a bounded `FragmentElementScanSucceeded=false` result without emitting the exception text or local path. The HOST receives only the two file hashes, byte sizes, counts, and boolean diagnostics; the XML stays Guest-local.

The new run uses a **different** evidence directory: `%LOCALAPPDATA%\CNG-A750O2-WfpStateStability-20261029`. It refuses to overwrite an existing new-stage directory. It never touches the old A.7.50O failure directory.

## 3. Static safety review

- Exact HOST VM UUID, active differencing disk path, zero VM NICs, empty DVD, sole pinned baseline checkpoint ID/name, original `CNG-WFP-Lab` Off, original checkpoint ID, and original connected-switch count are guarded before and after the Guest step.
- Guest identity is checked against the expected Windows 11 Build 26300 Hyper-V VM; physical NIC count must be zero.
- Only `netsh wfp show state` and `netsh wfp show options optionsfor=netevents` are invoked. No `netsh wfp set options`, `netsh wfp capture`, WFP engine open, filter enumeration API, filter add/delete, transaction, network probe, VM configuration mutation, or original-lab action is present.
- Two snapshots are taken three seconds apart. Hash equality is reported but is **not required to equal** for the diagnostic to finish; a differing hash is a meaningful result requiring analysis, not a reason to blindly retry.
- If the XML fragment scan cannot parse the state file, both snapshot hashes are still returned, the final HOST guard is run, then the script fails closed. If netevents option output fingerprints differ, that is also reported and the final HOST guard runs before failure.
- Only the command's declared summary data leaves the Guest. Raw WFP XML is not exported, copied to HOST, or committed to GitHub.

## 4. Expected markers (not yet observed)

```text
A750O2_VERIFIED_HOST_LAUNCHER=True
A750O2_HOST_PREFLIGHT_PASSED=True
A750O2_READONLY_STATE_STABILITY_BEGIN
A750O2_READONLY_STATE_STABILITY_END
A750O2_HOST_GUEST_ISOLATION_UNCHANGED=True
A750O2_NO_WFP_POLICY_OR_OPTION_WRITES=True
A750O2_NO_NETWORK_PROBES=True
A750O2_ORIGINAL_A750O_EVIDENCE_PRESERVED=True
A750O2_RAW_WFP_STATE_HASH_STABLE=True|False
A750O2_XML_FRAGMENT_SCANS_SUCCEEDED=True
A750O2_NETEVENTS_OPTION_FINGERPRINT_UNCHANGED=True
A750O2_READONLY_SNAPSHOT_AND_OPTION_CHECKS_COMPLETED=True
A750O2_PRODUCTION_NO_GO=True
```

The marker list above is the original planned success pattern, not the actual O2 result. Actual operator output is recorded at the top of this document; O2 captured both snapshots and passed its final isolation guard but aborted the overall diagnostic due to invalid zero-count assumptions. O3 and O31 have since completed actual analysis of those existing files; the next safe step is A.7.50O32 canonical per-policy-object comparison of the same files.

**Actual status:** `A750O_FAILURE_CAUSE_IDENTIFIED=True`; `A750O_OLD_EVIDENCE_PRESERVED=True`; `A750O2_TWO_SNAPSHOTS_CAPTURED=True`; `A750O2_FRAGMENT_SCANS_SUCCEEDED=True`; `A750O2_LITERAL_OBJECT_COUNTERS_INVALID=True`; `A750O2_NETEVENTS_OPTION_FINGERPRINT_UNCHANGED=True`; `A750O2_FINAL_HOST_GUARD_PASSED=True`; `A750O3_EXISTING_SNAPSHOT_DIFF_ANALYSIS_COMPLETED=True`; `A750O3_FINAL_HOST_GUARD_PASSED=True`; `A750O31_PATH_AWARE_DIFF_COMPLETED=True`; `A750O31_FINAL_HOST_GUARD_PASSED=True`; `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O321_FINAL_HOST_GUARD_PASSED=True`; `A750O322_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
