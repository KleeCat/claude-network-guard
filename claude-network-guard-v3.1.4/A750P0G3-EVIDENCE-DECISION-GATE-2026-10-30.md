# A750 P0G3 — Final read-only evidence and next decision gate

**Decision packet, 2026-10-30 JST. NOT AUTHORIZATION. Active WFP experiment: BLOCKED. Production: NO-GO.**

This is a repository-only evidence synthesis after the operator's actual read-only P0G2 and P0G3 HOST/Guest runs. It neither asks the Guest to execute new work nor changes `a732_wfp_guest_approval_manifest.json` or any security setting.

## What is actually known

| Observation | Evidence | Legitimate conclusion |
|---|---|---|
| HOST/Guest preflight and final isolation | P0G3 `HOST_PREFLIGHT_PASSED=True`, `FINAL_GUEST_GUARD_PASSED=True`, `FINAL_HOST_GUARD_PASSED=True`; physical NICs `0` | Guarded read-only operation completed in the offline disposable Guest |
| Audit subcategory: Filtering Platform Connection | `P0G3_CONNECTION_AUDIT=NONE` | Connection auditing was disabled at this observation time |
| Audit subcategory: Filtering Platform Packet Drop | `P0G3_PACKET_DROP_AUDIT=NONE` | Packet-drop auditing was disabled at this observation time |
| Overall Security log | `SECURITY_LOG_ENABLED=true`, total `SECURITY_LOG_RECORD_COUNT=3206` | Log is enabled and contains other events; **not** 3,206 WFP events |
| Bounded Security-event query | `EVENT_QUERY_COMPLETED=true`, events 5152, 5153, 5156, 5157 each `0`, `ENUMERATION_TRUNCATED=false` | Zero matching events in the successfully sampled 1,800-second interval |
| Earlier WFP net-event check | P0G2 net-event collection enabled, keyword mask 0, zero existing records in its bounded sample | No pre-existing event evidence from this separate source/window |
| Active filter/event correlation | `P0G3_ATTRIBUTION_PROVED=false`; no filter added, no traffic generated | **No active WFP filter attribution proved** |
| Read-only and production controls | Audit policy unchanged; Security-log/WFP policy/WFP option writes all 0; network probes 0; `P0G3_PRODUCTION_NO_GO=True` | No new execution permission or production clearance follows |

P0G3 source was verified before execution: observer SHA-256 `F765698A754B4126D5DBD3C8284A5064DF59BA840D0FAECEA8EE7EC2BFB0EF3C` (25,251 bytes), HOST SHA-256 `23A310DE72CDFAD2BD9805CCD54AD3914F37CA28076016EDE3DC4EEA6B839988` (17,371 bytes). Source-only CI [41029825146](https://github.com/KleeCat/claude-network-guard/actions/runs/41029825146) passed; *actual Guest observations* were provided by the operator afterwards. Source IDs and complete results: [P0G3 actual record](A750P0G3-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md).

## Decision: no existing independent event evidence for this case

The P0G2 and P0G3 availability checks are now **complete**. Neither passive channel delivered a correlatable WFP filter event. The disabled audit subcategories explain why Security audit events cannot currently supply independent attribution; Security log enablement alone does not enable these subcategories. Zero events in two bounded samples does not imply there is no WFP enforcement, does not validate a future filter, and cannot satisfy the existing independent-correlation evidence requirement.

**Do not repeat the identical passive query hoping to manufacture an event.** Do not prefill runtime `filterId`, active filter readback, recovered-case, or event-correlation evidence.

## Remaining paths — explicit boundaries

| Path | What can be done now | Extra approval or review required | Claim boundary |
|---|---|---|---|
| **A. Continue source-only readiness work (default)** | Review/build a three-phase baseline–active–recovered *design* and 30-case target/non-target matrix; define independent supervisor/abort/close/recovery state machine; perform ordinary source-only and read-only-default static CI | No new Guest permission for repository-only work; **writer-enabled compilation/execution still blocked** | No filter efficacy or independent attribution claim |
| **B. Separate audit-availability change proposal** | Draft an **exact** one-time offline Guest audit-setting experiment (two specified subcategory GUIDs only), capturing current state, guards, rollback and preservation rules | **Explicit prior human authorization for this audit-policy mutation**, separate from writer approval. Additional active traffic/writer approval still needed to generate/attribute events. No implicit authorization from an approved read-only preflight. | Enabling auditing would change future observability, not retroactively prove historical or filter-specific events |
| **C. Review a narrower, no-attribution claim** | Write a clear proposal explicitly distinguishing filter readback, application behavior and absence of independent event correlation | Evidence-requirement/schema owner and human must explicitly accept any narrowing. Existing A732 gate cannot be bypassed or silently rewritten. Active WFP writer approval remains independent. | Never label a no-event test as independently attributed |
| **D. Active isolated WFP experiment after readiness** | Only source review, preflight design and proposed rollback may be prepared now | Exact immutable reviewed writer, target/non-target hashes/AppIDs, object GUID schema, live collision check, full case matrix, event-evidence decision, recovery policy, hard 60-second bound and **case-specific approval**. Separate safety gate must be satisfied. | Until actual post-write evidence exists, active efficacy/recovery claims are unproved |

## Preconditions for any future change request

- A732 `authorization.state=NOT_GRANTED`, `explicit_case_by_case_permission=false`, `automatic_execution_allowed=false`; do not edit the manifest to satisfy a check, infer consent from this packet, or substitute a prior GitHub permission.
- Preserve the original `CNG-WFP-Lab`, its checkpoint, and the disposable Guest's independent HOST and Guest isolation checks. Do not auto-restore a checkpoint that may discard later artifacts.
- Before proposing a change to `auditpol`, identify exact before/after values, which two GUIDs and which success/failure modes would be enabled, log-retention/privacy handling, rollback, fail-closed behavior, and how attribution would be obtained. **Do not run `auditpol /set`** based on this packet.
- No `FwpmEngineSetOption` or other WFP diagnostic-option write without a separate grant; no `--lab-apply`, WFP object add/remove, guest adapter change, network probe, or writer-enabled build.
- The independent 60-second active-state supervisor, first-mismatch abort, dynamic session close, object-absence readback, recovery and target/non-target case matrix remain incomplete. Their success must not be invented. O322's canonical policy-object digest is narrower than a full WFP state hash and its manifest semantics remain an open review question.

**Next work queue:** complete the P0 source-only readiness review and a concrete, safely scoped evidence decision. No further Guest command is needed to close P0G3.

Source-level coverage, gap and failure-state mapping: [Source-only readiness review](A750P0-SOURCE-ONLY-READINESS-AND-FAIL-CLOSED-MATRIX-2026-10-30.md). This new review does not change the writer or any authorization. Stop before any active, mutating or evidence-claim-changing step and obtain the human's explicit case-specific decision.

Status: `P0G3_READONLY_COMPLETE=True`; `SECURITY_AUDIT_CONNECTION=NONE`; `SECURITY_AUDIT_PACKET_DROP=NONE`; `SECURITY_LOG_ENABLED=True`; `SECURITY_LOG_TOTAL_RECORDS=3206`; `WFP_AUDIT_EVENTS_IN_WINDOW=0`; `P0G2_NETEVENT_EVIDENCE=NO_USABLE_EVENTS`; `INDEPENDENT_ATTRIBUTION_PROVED=False`; `A732_APPROVAL_NOT_GRANTED=True`; `ACTIVE_WRITER_BLOCKED=True`; `PRODUCTION_NO_GO=True`.

Static, non-executing source-plan validation is now available: [30-case JSON](a750p0_source_only_30_case_plan.json), [unit contract](test_a750p0_source_only_30_case_plan.py) and [source-only readiness review](A750P0-SOURCE-ONLY-READINESS-AND-FAIL-CLOSED-MATRIX-2026-10-30.md). CI [41031866507](https://github.com/KleeCat/claude-network-guard/actions/runs/41031866507) passed 203 static Python tests plus Windows read-only checks. No runtime claim or new approval follows.

Updated source-only design reference: [independent supervisor and O322 digest boundary](A750P0-INDEPENDENT-SUPERVISOR-AND-O322-DIGEST-BOUNDARY-2026-10-30.md). CI [41034844291](https://github.com/KleeCat/claude-network-guard/actions/runs/41034844291) passes **216 Python tests** and Windows read-only checks for the **unexecuted** 26-case source contract. This is not an approval to change audit policy, build a writer or relax the independent event-evidence gate.

Output-evidence separation now has a [pure-text synthetic oracle](a750p0_source_only_probe_output_oracle.py), with all 30 planned cases exercised **only as fabricated text fixtures** by [source-only tests](test_a750p0_source_only_probe_output_oracle.py). Neither matched exit codes nor supplied simulated listener health can prove a filter-specific WFP event; real Guest cases and separate case-specific permissions remain pending.

Proposed but **not approved** precise two-subcategory audit-only scope: [P0G4 approval boundary](A750P0G4-AUDIT-EVIDENCE-APPROVAL-BOUNDARY-2026-10-30.md). It requires a fresh before-value snapshot and a tested independent rollback mechanism before any change, and carries **no** WFP writer/traffic permission. Do not use the draft as authorization.

Latest source-only CI [#41036397260](https://github.com/KleeCat/claude-network-guard/actions/runs/41036397260) passed 253 Python tests and Windows default read-only checks, including the *proposed but unapproved* P0G4 audit-change scope. Current grant remains `NOT_GRANTED`; audit-only rollback supervisor is not implemented or tested. No Guest mutation or event attribution follows from CI.

After P0G3 the team completed repository-only P0G4 simulation/constraints without any Guest mutation. [CI #41038129148](https://github.com/KleeCat/claude-network-guard/actions/runs/41038129148) passed 270 Ubuntu Python tests and Windows read-only checks, including producer-crash/independent synthetic watchdog and listener-topology failure cases. This is **not** a real audit rollback controller; actual authorization, independent rollback readiness and WFP event attribution all remain absent. No same-observer P0G3 rerun is needed.

Final source-only CI [#41038521954](https://github.com/KleeCat/claude-network-guard/actions/runs/41038521954) passed 278 Python static/model tests plus Windows read-only checks. It includes the P0G4 exact two-GUID synthetic restore state machine. **No actual audit setting changes, real audit rollback, independent active WFP attribution, or permission were produced.** A732 `NOT_GRANTED`, PR Draft, production NO-GO.
