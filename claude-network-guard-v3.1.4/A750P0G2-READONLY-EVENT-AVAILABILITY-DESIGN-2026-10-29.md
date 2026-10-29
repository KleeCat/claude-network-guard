# A750 P0G2 — Read-only existing WFP event availability check (design only)

**2026-10-29 JST. DESIGN ONLY / NOT IMPLEMENTED / NOT COMPILED / NOT RUN. No diagnostic option changes are permitted.**

## Purpose

After the actual P0G1 HOST/Guest run, the six proposed GUIDs were absent from both pinned historical snapshots and all isolation guards passed. The next evidence gap that can be investigated without an active experiment is whether the current disposable Guest already exposes WFP network events to a bounded read-only observer. This document defines a separate pre-write capability check. It does not authorize a WFP writer or change the approval manifest.

## Explicit no-mutation contract

The future observer and its HOST launcher must not:

- call any WFP add/delete/enable/disable/transaction-write API;
- call `FwpmEngineSetOption0`, alter audit policy, enable capture, or change event collection settings;
- create traffic, start listeners, launch either Probe, or contact external destinations;
- modify Guest files other than a newly named evidence directory and the observer binary/output explicitly scoped for this read-only check;
- export raw event payloads, raw AppIDs, user/network metadata, or credentials.

If these constraints cannot be statically established, stop before compilation or execution. The observer should use an explicit read-only WFP session and a strict wall-clock/output bound. Do not assume that reading a setting proves that historical events exist or that an event's filter ID is causally associated with a particular synthetic connection.

## Required sequence

1. **HOST guard first.** Verify exact VM ID `4fd64c9b-5e10-401a-a834-d3996200e315`, expected VM name/state, exact VHD path, one immutable baseline checkpoint, no VM network adapters, DVD ejected, and original `CNG-WFP-Lab` still Off with its original checkpoint and no connected adapter. Abort before Guest access on any mismatch.
2. **Guest identity/read-only prerequisites.** Through PowerShell Direct, verify expected computer name `DESKTOP-PKUS0NG`, Windows build `26300`, physical NIC count 0, administrator context, and expected toolchain only if needed. Record actual UTC/local clock and timezone; do not use a previous run's timestamp as current evidence.
3. **Read current collection configuration only.** Query the documented WFP netevents option through a read-only API and record the typed result/status. Do not call a SetOption API. If the query is unsupported, denied, malformed, or returns an unknown value, report `UNAVAILABLE_OR_INCONCLUSIVE`, not disabled or enabled.
4. **Bounded event enumeration.** If and only if the documented read API is available without changing settings, enumerate only already-existing events in a bounded time window and fixed maximum record count. Record status codes, count, time bounds, and whether required correlation fields are present. Avoid logging raw addresses, AppIDs, process metadata, or opaque event payloads to HOST artifacts.
5. **Strict correlation assessment.** For each record considered usable, verify typed availability of event timestamp, event type, layer ID, filter ID and the minimum fields required by the proposed claim. Never infer an event from a filter inventory count or from the current `netevents` option fingerprint. Historical events from unrelated traffic must not be described as evidence for the future experiment.
6. **Final HOST/Guest guard.** Re-read VM identity, state, adapter count, disk path, DVD, checkpoints, original VM state and adapters after the session closes. Emit the final pass marker only if cleanup and all guards succeed. Credential cancellation, API failure, timeout, serialization failure, or cleanup failure must not produce a success marker.
7. **Preserve raw data in Guest.** Only emit a minimal redacted summary. Raw event details remain Guest-local and require separate manual redaction review before any export.

## Output states

Use exactly one terminal classification:

- `AVAILABLE_FOR_FUTURE_CASE_REVIEW`: the read-only option query and event enumeration worked, and at least one existing event has all required typed fields. This does not prove causal attribution for a future case.
- `NO_USABLE_EXISTING_EVENTS`: read access worked, but no existing event met the minimum field requirements.
- `UNAVAILABLE_OR_INCONCLUSIVE`: access denied, unsupported API, unknown option state, malformed records, timeout, missing required fields, or any other ambiguous outcome.
- `ABORTED_GUARD_OR_CLEANUP_FAILURE`: any HOST/Guest identity, isolation, cleanup, or output-integrity check failed.

No result may say that active filter attribution passed: no active experiment has been authorized or run.

## Relationship to current evidence and approval

The actual P0G1 result is recorded in [A750P0G1 actual HOST/Guest result](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md). It confirms six proposed GUIDs are absent from two hash-verified historical snapshots; it does not replace a live pre-write collision query.

The original FIX11 candidate remains rejected as-is because its target path/hash do not match the tested target Probe, its provider/object schema is incomplete, and its deadline does not guarantee a hard 60-second active-state bound. A separately named corrected candidate still needs its own source hash, static review, offline tests and exact case plan. This P0G2 design does not fix those blockers.

The authorization manifest remains unchanged: `authorization.state=NOT_GRANTED`, `explicit_case_by_case_permission=false`, `automatic_execution_allowed=false`. Do not compile a writer-enabled build, invoke `--lab-apply`, create/delete/modify WFP objects, change diagnostic settings, or run active target/non-target cases until the human explicitly approves the exact reviewed scope through the approved authorization process.

**Status:** `P0G1_ACTUAL_PASS=True`; `P0G2_READONLY_EVENT_CHECK_DESIGN_ONLY=True`; `EVENT_AVAILABILITY_NOT_YET_MEASURED=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
