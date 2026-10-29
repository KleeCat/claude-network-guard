# A.7.50G — Post-build static audit, L1 readiness, and WFP approval gate (no execution)

**Date: 2026-10-29 JST. Outcome: repository-side review completed; no new HOST or Guest command executed.** Current VM-only A.7.50F compile/dry-run passed. Actual WFP writer is **NOT APPROVED**, production **NO-GO**.

## Grounded latest Guest evidence

- Correct new VM UUID `4fd64c9b-5e10-401a-a834-d3996200e315`; ZERO Hyper-V NIC and ZERO Guest physical NIC. Original `CNG-WFP-Lab` Off, previous checkpoint ID unchanged; new baseline checkpoint `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f` unchanged.
- A.7.49H MSVC x64 14.44.35207, Windows 11 SDK 10.0.26100.0 install PASS; A.7.50E C++ smoke program execution PASS.
- A.7.50F GitHub blob+SHA256 pinned three files, transferred via HOST PowerShell Direct to Guest. Two C++ binaries compiled with writer flags absent: `A750_COMPILER_EXIT_CODE=0`, default dry-run PASS, probe `--help` PASS, `A750F_BUILD_EXIT_CODE=0`.
- Read-only EXE `CNG-WfpLab-READONLY.exe` SHA256 `0521E54C01251C91BB7A77C1DE7582FFB448A5E004702DF4B6FCF3243B0A686A`; loopback Probe EXE SHA256 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`.
- Reported `dumpbin /imports` rejected WFP engine API imports, writer object absent and Guest adapter count zero. **No loopback network test, no WFP rule write, no filter readback/event or rollback test was performed in the new Guest.**

## A.7.50G static source review (repository read only)

1. `wfp_lab/CNG-WfpLab.cpp` (git blob `ce5b860d5c8a09ec6a0520bde1470d58c9bdf1ea`) puts the WFP write API branch behind `#if defined(CNG_ENABLE_LAB_APPLY)`, demands a separate `CNG_ACK_LAB_BUILD` macro if enabled, and the default binary refuses any apply argument. The binary actually built in A.7.50F had no WFP engine imports.
2. `wfp_lab/A750-READONLY-COMPILE-DRYRUN-VM-ONLY.ps1` (git blob `bcf12cee4710dca9c1418cdbed07fa330c75fbf2`) explicitly clears `CL` and `_CL_`, never passes the two opt-in macros, compiles default program and loopback Probe, executes only no-argument dry-run and Probe `--help`. It also avoids the earlier `Start-Process -Wait` process-tree wait by directly calling Guest-local cmd. The script **was executed in A.7.50F and passed**, superseding its original `NOT EXECUTED` header comment.
3. The **later separate candidate** `wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp` (git blob `d555ac96a2cd4238267ff9ebbc0f75210f44a167`) pins probe SHA256 `CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E`, which **does not match** the freshly compiled A750F Probe `9503769F...`. Its precondition would fail with this artifact. **Do not silently change that pin or run/compile the FIX11 writer; this is a different unapproved candidate** requiring separate source/fixture review.
4. FIX11 writer source assumes `%TEMP%\CNG-Lab\CNG-LabProbe.exe`, whereas the A750F probe currently lives under Guest `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`. The only execution so far was Probe `--help`; this binary/path is **not** an approved FIX11 fixture.
5. `CNG-LabEchoServer.ps1` source binds only IPv4 `127.0.0.1` and IPv6 `::1` on expected loopback test ports; `CNG-LabRunCases.ps1` defines five baseline cases and invokes only `CNG-LabProbe.exe`. **This is static source inspection, not permission to launch the echo server or run network probes.** Both scripts predate new Guest identity pinning and are not yet hash-staged into it.

## A.7.32 approval gate remains blocked

Read-only comparison of the currently committed `a732_wfp_guest_approval_manifest.json` with `a732_wfp_guest_approval_gate.py` finds **18 required missing facts**: exact filter schema review; 2 non-target baseline/recovered witnesses; clock/timezone; 5 test/active/readback/attribution evidence fields; expected filter/layer IDs; 2 SHA256 fields for tested stub and reviewed candidate writer; 2 SHA256 fields for baseline/recovery Guest WFP state; 2 named GUIDs; virtual test AppID list; exact object manifest. This is a **static field check**, not a fresh actual Python gate execution.

`authorization.state` remains `NOT_GRANTED` and the manifest state is `BLOCKED_PENDING_ENVIRONMENT_AND_EXPLICIT_APPROVAL`. Even if factual fields were populated, this approval gate is designed to return `MANUAL_REVIEW_REQUIRED`, never permission to run WFP. Some missing fields (active filter IDs, classification events, recovered case) inherently require post-execution evidence, so they must **not** be manufactured or supplied from dry-run output. Initial permission requires a separate scoped human decision with a pre-execution plan; this existing gate is not an automated dispatcher.

## Next eligible actions

**Without user host action or additional permissions:** publish actual build evidence, correct outdated README/test-plan claims, statically review separated FIX11 candidate and approval cards, outline a safe *proposed* L1 baseline-only loopback test (unexecuted), and maintain NO-GO.

**Potential next HOST/Guest phase, only after operator scope review:** in the same zero-NIC new Guest, stage only independently hash-verified loopback echo server, runner and pinned Probe. Consider baseline-only five `127.0.0.1`/`::1` scenarios with no WFP filter writes and with guaranteed bounded cleanup; do not run old `RuleActive` instructions, real Claude/Clash/WSL, any `--lab-apply`, or the unreviewed FIX11 candidate. No new network adapter or vSwitch. All results must be reported as L1 baseline, not WFP proof.

**A7-01 WFP writer gate:** remain strictly BLOCKED until separately defined exact writer/fixture IDs, filter schema, recovery and rollback/cleanup, readback-event evidence plan, privacy review, and case-by-case user authorization. Do not treat A750F as that authorization.

**Status:** `A750F_DEFAULT_READONLY_BUILD=PASS`; `A750G_STATIC_REVIEW=COMPLETE`; `A7_01_WRITER=NOT_GRANTED`; `A7_01_LOOPBACK_BASELINE=NOT_RUN_IN_NEW_GUEST`; `PRODUCTION=NO_GO`.
