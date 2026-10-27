# Claude Network Guard v3.1.4 — FIX5 isolated WFP laboratory validation

**Status:** PASS for the scoped functional laboratory test; **not a production certification**.

**Date:** 2026-10-27 (JST).  
**Environment:** Dedicated offline Hyper-V guest `CNG-WFP-Lab`, known checkpoint `Before-WFP-Lab`.  
**Evidence source:** Operator-supplied console logs from the guest and prior host isolation checks in the ongoing test session. This report does **not** claim that GitHub Actions executed the WFP writer.

## Executable and CI provenance

- FIX5 source: `CNG-WfpLab-FIX5-RuleActiveAuto.cpp`
  - GitHub blob SHA: `ba4022322479556fa5ea8b1c03f5f08d68a73945`
  - Source SHA-256 (build pin): `07699B0E33998E77F7AC29D4FAF463F1748169916FED01A7DB363484043D8DCA`
- Workflow: `.github/workflows/cng-v314-lab-fix5-ruleactive-build.yml`. Manual-only `workflow_dispatch` restored after one-time compile.
- Build-only Windows GitHub Actions [run 40467838240](https://github.com/KleeCat/claude-network-guard/actions/runs/40467838240): **success**; no produced executable was run in CI.
- Temporary artifact ID: `12717098079`, `CNG-v3.1.4-LAB-FIX5-RULEACTIVE-NOT-RUN`.
- Artifact ZIP SHA-256: `F6B0D60C36C56DEAF56329C59C6C2376BB6B3B345C5FEFC7C40830B7F868B24A`.
- Lab-enabled FIX5 EXE SHA-256, verified in guest: `8B2D0B5C01E7A0AA828BC92049E69D1E8ED56F62B1164B7F1B8CAF300E6BB940`.
- Pinned loopback-only `CNG-LabProbe.exe` SHA-256: `CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E`.

## Scope and isolation guards

- Host Hyper-V adapter switch name was previously checked as empty; **do not connect any Hyper-V virtual switch**.
- Guest verified `Microsoft Corporation / Virtual Machine`; visible `Get-NetAdapter` Up count = 0.
- Guest elevated session, BFE running, expected probe and writer hashes, no active lab writer, no previous named lab objects.
- Four app-ID-scoped WFP BLOCK filters in a **dynamic session**; the experimental writer is never run on the host.
- Manual confirmation `LAB ONLY - NO CLAUDE` was entered.
- FIX5 ran the five hardcoded loopback-only probe cases automatically, with per-probe timeout and short bounded session.

## Results

### Baseline: PASS 5/5

Guest timestamp: `2026-10-27T07:42:57.8770116Z` (16:42 JST).

All five loopback cases succeeded without temporary lab filtering.  
`===== END: Baseline mismatches=0 =====`  
`BASELINE_EXIT_CODE: 0`  
`FIX5_BASELINE_PASSED`

### WFP metadata readback: PASS 4/4

Created filter IDs: `67928`, `67929`, `67930`, `67931`.  
Each returned action `0x1001` (BLOCK), correct ID, expected condition count, correct layer and sublayer, `flags=0x40` (INDEXED), `unexpectedFlags=0x0`, `flagsMatch=1`, `disabledFlag=0`.  
`LAB_DIAGNOSTIC_READBACK_MATCHED=4`

### RuleActive: PASS 5/5 expected behaviors

| Case | Expected | Observed | Probe exit | Match |
| --- | --- | --- | ---: | --- |
| TCP IPv4 127.0.0.1:7898 | Success | Connected | 0 | Yes |
| TCP IPv4 127.0.0.1:7899 | Failure | WSA 10013 | 1 | Yes |
| UDP IPv4 127.0.0.1:7898 | Failure | WSA 10060 (ACK timeout) | 1 | Yes |
| TCP IPv6 ::1:7898 | Failure | WSA 10013 | 1 | Yes |
| UDP IPv6 ::1:7898 | Failure | WSA 10060 (ACK timeout) | 1 | Yes |

`LAB_RULEACTIVE_MISMATCHES=0`  
`LAB_DYNAMIC_SESSION_CLOSED`  
`LAB_RULEACTIVE_TEST_COMPLETE`  
`FIX5_RULEACTIVE_EXIT_CODE: 0`

### Final cleanup and recovery: PASS

Guest recovered timestamp: `2026-10-27T08:03:11.1197948Z` (17:03 JST).

- No matching running `CNG-WfpLab*.exe` processes found.
- `netsh wfp show state` successfully exported `CNG-WFP-FIX5-Final.xml`.
- Named lab filters/sublayer markers in exported state: `RemainingLabMarkers: 0`.
- `FIX5_CLEANUP_CHECK_PASSED`.
- All five loopback tests **succeeded** again.
- `===== END: Recovered mismatches=0 =====`
- `RECOVERED_EXIT_CODE: 0`
- `FIX5_RECOVERY_VERIFIED`

## Interpretation and limitations

**The baseline → RuleActive → recovered behavior matches the intended lab policy and indicates that temporary policy enforcement behaved as expected for the five specified loopback cases.** The readback and session close succeeded, and the post-run state search found no named experimental rules.

This evidence does **not** establish exact filter-level WFP attribution: a failed probe or UDP ACK timeout alone cannot prove which filter classified the flow. The named-marker search is not an exhaustive enumeration of every possible WFP object. The test does not establish host firewall safety under deployed production conditions, external-network behavior, persistence, other processes, race-free operation, or suitability to protect Claude.

**Next gate, only if needed:** separate read-only WFP event attribution in the *offline guest*, followed by an explicit production design/security review. Do not repurpose the laboratory writer or attach a virtual switch to this VM.
