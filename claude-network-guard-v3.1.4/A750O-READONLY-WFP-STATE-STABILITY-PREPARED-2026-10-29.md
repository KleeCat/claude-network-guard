## Actual A.7.50O attempt: XML parser stopped; use separate A.7.50O2 only

Actual operator output confirms the original A.7.50O launcher passed HOST preflight and failed in `XmlDocument.Load($file)` with `multiple root elements`, line 48194 position 2. It did **not** complete two snapshots or the final HOST guard. The original Guest evidence directory `%LOCALAPPDATA%\CNG-A750O-WfpStateStability` must be preserved. Do not rerun this original script or delete its files.

The correction is prepared separately as [A.7.50O2 recovery plan](A750O2-READONLY-WFP-STATE-STABILITY-RECOVERY-2026-10-29.md) and [pinned A.7.50O2 script](wfp_lab/A750O2-HOST-READONLY-WFP-STATE-STABILITY.ps1). It uses a new Guest directory, `XmlReader` `ConformanceLevel.Fragment`, and a final HOST guard even if hashes differ or XML scan fails. A.7.50O2 has **not** yet been run.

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

`A750L_NON_TARGET_L1_BASELINE_PASS_5_OF_5=True`; `A750M_TARGET_NON_TARGET_APPID_DISTINCT=True`; `A750O_SCRIPT_PINNED=True`; `A750O_WINDOWS_EXECUTION_NOT_RUN=True`; `A750O_BASELINE_STATE_HASH_NOT_YET_OBSERVED=True`; `WFP_WRITER_NOT_APPROVED=True`; `PRODUCTION_NO_GO=True`.
