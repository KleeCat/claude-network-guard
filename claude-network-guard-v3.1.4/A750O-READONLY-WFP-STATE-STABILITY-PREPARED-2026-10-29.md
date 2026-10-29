## A.7.50O history: first parser failure, O2 snapshots captured, O3 diff prepared

Actual operator output confirms the original A.7.50O launcher passed HOST preflight and failed in `XmlDocument.Load($file)` with `multiple root elements`, line 48194 position 2. It did **not** complete two snapshots or the final HOST guard. The original Guest evidence directory `%LOCALAPPDATA%\CNG-A750O-WfpStateStability` must be preserved. Do not rerun this original script or delete its files.

The O2 correction was subsequently run: it created both pinned snapshots, completed the final HOST/Guest guard, and kept the netevents option fingerprint stable. The overall O2 stage aborted because its literal element-name counters all returned zero. [A.7.50O3 diff plan](A750O3-READONLY-SNAPSHOT-DIFF-ANALYSIS-PREPARED-2026-10-29.md) and [pinned O3 script](wfp_lab/A750O3-HOST-READONLY-SNAPSHOT-DIFF-ANALYSIS.ps1) now analyze the existing snapshots without recapturing WFP state. O3 is prepared, not yet run.

---
# A.7.50O — Read-only WFP state snapshot stability check (first attempt failed)

**2026-10-29 JST. The original A.7.50O was actually attempted and failed at XML parsing before completing the second snapshot or final HOST guard. Do not rerun the original script. The corrected A.7.50O2 is prepared separately and has not been run. This is a read-only diagnostic track and does not authorize a WFP writer.**

## Purpose

A.7.50I/I2 gave per-layer accessible filter counts, not a complete before/after state hash. A.7.50O will use Microsoft's documented `netsh wfp show state file=<path>` twice, three seconds apart, inside the exact disconnected disposable Guest; raw XML remains in the Guest and only SHA256, byte length, and aggregate counts of XML elements named `filter`, `provider`, `sublayer`, `callout` are returned. It also reads `netsh wfp show options optionsfor=netevents` before and after, comparing a hash of the command output. It never uses `netsh wfp set options`, `netsh wfp capture`, or any WFP filter write API.

Official syntax: [Microsoft Learn — netsh wfp](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp) documents `show state file=<path>` as displaying current WFP/IPsec state, and `show options optionsfor=netevents` as reading the current event-diagnostic option. The same documentation distinguishes the mutating `set options` and `capture` commands, neither of which this script invokes.

## Pinned HOST script

- [`wfp_lab/A750O-HOST-READONLY-WFP-STATE-STABILITY.ps1`](wfp_lab/A750O-HOST-READONLY-WFP-STATE-STABILITY.ps1)
- GitHub blob SHA-1: `878475e5f571e00c74bb9d7594db70b490ad7e2e`
- Raw UTF-8 file SHA-256: `FB974C0F1625961C789E2EBCFCBE0162081FFF20423EE59DB9E1E5EE34DE54CE`
- File size: 7,959 bytes.

## Safety and output

- HOST checks exact new VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`, active differencing disk, zero virtual NICs, empty DVD, baseline checkpoint `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`, original `CNG-WFP-Lab` Off and original checkpoint `ab477f2d-9128-49e1-925b-4986a78e5d5b`, before and after.
- Guest checks Windows 11 build 26300, expected VM identity and zero physical NICs. It refuses to overwrite an existing staging directory.
- Raw XML files are retained only in Guest `%LOCALAPPDATA%\CNG-A750O-WfpStateStability`. HOST output does not include raw XML, raw filter IDs/GUIDs, paths inside the XML, or app metadata. The raw XML may contain sensitive system configuration, so do not copy it to HOST or GitHub.
- The script performs no WFP policy writes, no WFP option writes, no network probes and no VM configuration changes. It makes only local Guest evidence files.
- If the two raw state hashes match and counts match, the snapshot is byte-stable across the short sample window. If they differ, the script reports both hashes and counts; **do not assume recovery hash equality will work** until the difference is understood. This is a stability probe, not a full audit or authorization.

## Current status

`A750L_NON_TARGET_L1_BASELINE_PASS_5_OF_5=True`; `A750M_TARGET_NON_TARGET_APPID_DISTINCT=True`; `A750O_FIRST_XML_PARSER_FAILURE=True`; `A750O2_SNAPSHOTS_CAPTURED=True`; `A750O2_RAW_HASHES_DIFFER=True`; `A750O2_LITERAL_OBJECT_COUNTERS_INVALID=True`; `A750O3_SCRIPT_PINNED=True`; `A750O3_WINDOWS_EXECUTION_NOT_RUN=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
