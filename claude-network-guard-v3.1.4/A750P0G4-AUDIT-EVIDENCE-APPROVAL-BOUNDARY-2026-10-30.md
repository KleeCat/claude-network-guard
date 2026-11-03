# A750 P0G4 — Proposed precise Security audit scope and approval boundary

**2026-10-30 JST — review document only. DOES NOT GRANT PERMISSION. DOES NOT APPLY AUDITPOL SETTINGS.**

**2026-11-03 follow-up:** [watchdog protocol and compound restoration failures](A750P0-SUPERVISOR-AND-RECOVERY-REVIEW-2026-11-03.md)
are now modeled and tested. A stale readiness file can no longer let a normal
producer reapply synthetic state after watchdog expiry, and conflict/error exits
are nonzero. This is still temporary JSON only; actual audit rollback readiness
and authorization remain false.

P0G3 successfully established that the disposable offline Guest has the Security log enabled but both relevant Filtering Platform audit subcategories were disabled: Connection=`NONE`; Packet Drop=`NONE`. Its completed 30-minute query returned zero event IDs 5152/5153/5156/5157, despite 3,206 total Security log records. This **availability observation is complete** but does not provide independent attribution.

This source-only P0G4 draft exists to make an eventual request *specific*. It is **not runnable**, contains no administrator credentials, no `auditpol /set` script, and does not alter the A732 authorization manifest. The reviewer can independently inspect the exact machine, GUIDs, settings, time window, privacy risks and restoration obligations.

## Proposed audit-only scope — NOT APPROVED

| Setting | P0G3 actually observed | Proposed temporary mode for a future approval | Restore source of truth |
|---|---|---|---|
| Filtering Platform Connection, GUID `{0CCE9226-69AE-11D9-BED3-505054503030}` | `NONE` | `SUCCESS_AND_FAILURE` | **Freshly captured exact prechange value**, not a hard-coded assumption |
| Filtering Platform Packet Drop, GUID `{0CCE9225-69AE-11D9-BED3-505054503030}` | `NONE` | `FAILURE` | **Freshly captured exact prechange value**, not a hard-coded assumption |

Proposed maximum time in changed state: **180 seconds**. This limit is only a *design target*, **not an implemented or verified watchdog guarantee**. The independently supervised rollback required before use does not yet exist and was not tested. A future audit-only approval would authorize **neither WFP writer nor traffic generation** and would not by itself yield any filter-specific events.

## Preconditions before ANY change

- Exact disposable Guest ID `4fd64c9b-5e10-401a-a834-d3996200e315`; zero HOST VM adapters, zero Guest physical NICs, no external egress, independent local rescue console. Do not affect the original `CNG-WFP-Lab` or its checkpoint.
- Fresh **read-only** `auditpol /get` on both GUIDs and a fresh Security-log health read. Require exact GUID matches and verify the actual inclusion value, not translated header text or exclusion setting. If either differs from the last reviewed `NONE`, **stop and re-review**; do not override external changes.
- Capture exact two **fresh** prechange values. Enforce human case-specific permission and a separately tested independently scheduled rollback supervisor that can restore the original two settings even after the main command exits or times out. No hard deadline is proved from a PowerShell `finally` block alone.
- Scope writes to the two subcategories *only*. Avoid broad `auditpol /set /category` changes. No global Security logging reset, event log clearing, WFP option changes, network probes, writer compilation, or VM network reconfiguration.
- Validate both new values with a fresh read-only auditpol query. In the approved window, **do not** run any traffic-generating WFP test without another separate authorization.
- On exit, failure, timeout or isolation change: restore the **recorded actual prechange values** on these two GUIDs, independently verify restored inclusion values and final HOST/Guest guards. Preserve primary and rollback error codes separately; if rollback is uncertain, report **RECOVERY_UNVERIFIED**, never silently claim success or trigger automatic VM checkpoint restore.
- Enabling connection success auditing can rapidly increase Security log volume; account for log retention, privacy, event export redaction and storage pressure. The proposal cannot guarantee no OS Security-log writes *if a future human approves enabling auditing*.

## Why audit-only enablement is not the next automatic action

There is no authorized writer, no independent 60-second active-state supervisor and no validated three-phase runtime test today. Enabling audit modes alone would change future observability without proving what filter would have blocked or allowed a connection. It will not reconstruct missing past events. The existing independent event-evidence requirement remains unsatisfied. This draft identifies a potential controlled future measurement, **not the instruction to execute it**.

Machine-checkable review scope: [a750p0g4_proposed_audit_change_scope.json](a750p0g4_proposed_audit_change_scope.json); [pure static tests](test_a750p0g4_proposed_audit_change_scope.py). Related evidence: [P0G3 actual result](A750P0G3-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md), [30-case matrix](a750p0_source_only_30_case_plan.json), [26 unexecuted fail-closed cases](a750p0_source_only_failure_injection_contract.json).

**Current state:** `P0G4_AUDIT_CHANGE_EXECUTED=False`; `P0G4_AUDIT_CHANGE_AUTHORIZED=False`; `ROLLBACK_SUPERVISOR_READY=False`; `P0G3_PASSIVE_OBSERVATION_COMPLETE=True`; `A732_AUTHORIZATION=NOT_GRANTED`; `WFP_WRITER_BLOCKED=True`; `PRODUCTION_NO_GO=True`.

## CI validation (source-only, not permission)

[GitHub Actions #41036397260](https://github.com/KleeCat/claude-network-guard/actions/runs/41036397260) completed **SUCCESS**: 253 Python tests, approval/repository guardrails and Windows PowerShell 5.1/7 plus default read-only compile/link/import checks. The review-scope JSON and its static tests validate exact GUIDs, proposed temporary modes, fresh-prechange restoration rules and **no current permission to write**. The temporary self-workflow-only trigger has been removed again; A732 remains `NOT_GRANTED`, the writer compile barrier is unchanged, PR #1 is Draft and unmerged, and rollback readiness is still **false**. This was not a Guest run or an audit setting change.

## Separate-process synthetic rollback rehearsal (safe CI only)

The [watchdog simulator](a750p0g4_synthetic_watchdog_rehearsal.py) and [cross-platform tests](test_a750p0g4_synthetic_watchdog_rehearsal.py) exercise an **actual separate OS process** in GitHub CI, but manipulate **only two fixed fake JSON audit-state values** within a uniquely marked temporary directory. The synthetic producer exits abruptly without cleanup; an already-ready independent process subsequently returns the fake file to its baseline. Additional negative tests cover no mutation, tampered baseline, unexpected external fake change, wrong marker/token, and timeout bounds. Real audit-policy changes, Guest access, WFP operations, network calls, checkpoints and credentials are absent.

**This is an engineering rehearsal, not a real Guest restoration implementation or verified 180-second safety guarantee.** It does not run `auditpol /set` and cannot prove restoration of real Windows audit subcategory settings after a Guest or host crash. The P0G4 proposal's `rollback_ready=false`, `independent_rollback_supervisor_implemented=false`, `active_change_allowed=false`, and A732 `NOT_GRANTED` must all remain unchanged.

## Independent supervisor is also a failure point — synthetic negative test

The cross-platform rehearsal now explicitly terminates the **independent synthetic watchdog itself** before its deadline. As designed, the fake changed JSON remains un-restored, no completion record is produced and no successful-rollback claim is allowed. Another negative case corrupts the synthetic directory marker after readiness; the watcher refuses to overwrite a state whose ownership cannot be verified. These tests make the limitation concrete: even separate-process rollback is not a guaranteed hard deadline across monitor crash, OS stalls, Guest loss or credential failure. **Actual Guest audit rollback readiness remains false and unapproved.**

## Latest cross-platform synthetic watchdog CI — completed, not authorization

[GitHub Actions #41038129148](https://github.com/KleeCat/claude-network-guard/actions/runs/41038129148) **SUCCESS**: 270 Python source-only tests on Ubuntu, nine dedicated Windows synthetic watchdog tests, and existing Windows read-only PowerShell/MSVC checks. The fake producer's abrupt exit and a separate fake-state-restoring process were tested; supervisory-process death, marker tampering, baseline modification, unexpected fake-state conflict, absent mutation and invalid scope/token were also tested. The 30-case listener topology/health simulation likewise passed. The supervisor deliberately accesses only uniquely marked temporary JSON; there is **no** real `auditpol /set`, Guest/VM access, WFP activity or external traffic. Even the separately running simulated watcher **does not** make `rollback_ready` true for actual Windows audit configuration, nor establish a 180-second hard guarantee. A732 remains `NOT_GRANTED`, active writer blocked, production NO-GO.

## Two-GUID simulated audit restore state model (not a mutator)

[a750p0g4_synthetic_audit_restoration_model.py](a750p0g4_synthetic_audit_restoration_model.py) and [pure tests](test_a750p0g4_synthetic_audit_restoration_model.py) model only two exact audit GUIDs and their proposed temporary modes. They reject a fresh-before value differing from the reviewed `NONE/NONE`, exercise first/second synthetic-set failures, mock readback mismatches, reverse-order exact restore, partial restore failures and lost simulated supervisor, and separately preserve primary/cleanup error codes. The synthetic approval parameter is **never an actual authorization**. The module has no OS, subprocess, filesystem, network, VM or WFP capabilities. It cannot change real audit settings or prove a 180-second restoration bound.

## Final source-only P0G4 run — 2026-10-30 JST

[GitHub Actions #41038521954](https://github.com/KleeCat/claude-network-guard/actions/runs/41038521954) completed **SUCCESS**: 278 Python tests, nine synthetic watchdog tests run independently on Windows, and the existing Windows PowerShell 5.1/7 / read-only MSVC checks. The new [exact two-GUID synthetic restoration model](a750p0g4_synthetic_audit_restoration_model.py) and [pure unit tests](test_a750p0g4_synthetic_audit_restoration_model.py) exercise stale prechange values, partial synthetic set failures, readback mismatch, reverse-order restoration, either per-GUID restore failure and supervisor loss. Both the simulated model and tempfile watcher have **no real auditpol or Guest write path**. CI proves only mocked logic and separate-process fake-state behavior, **not real audit-policy restoration**. The real 180-second rollback supervisor remains unimplemented, untested and unauthorized. A732 remains `NOT_GRANTED`; production NO-GO.
