# A750 P0G2 — Read-only existing WFP event availability check

**2026-10-30 JST. ACTUAL HOST/GUEST READ-ONLY RUN COMPLETED: NO_USABLE_EXISTING_EVENTS. All final guards passed; no WFP/option writes or network probes. No diagnostic option changes are permitted.**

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

## Read-only implementation draft and API contract

The separate source draft is [`wfp_lab/CNG-WfpLab-A750P0G2-ReadonlyNetEventObserver-NotRun.cpp`](wfp_lab/CNG-WfpLab-A750P0G2-ReadonlyNetEventObserver-NotRun.cpp). It is deliberately separate from the WFP writer and does not create network traffic.

- It opens a read-only WFP engine handle and queries `FWPM_ENGINE_COLLECT_NET_EVENTS` and `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` only with `FwpmEngineGetOption0`. The API returns typed option values and requires engine read access; returned option memory must be freed. It never calls `FwpmEngineSetOption0`. [Microsoft: `FwpmEngineGetOption0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginegetoption0)
- It enumerates only pre-existing events from a fixed 30-minute UTC window and at most 64 records, using `FwpmNetEventCreateEnumHandle0` and `FwpmNetEventEnum2`. Microsoft documents that enumeration returns events logged before the enum handle was created; it is not a live subscription and cannot prove future-case attribution. [Microsoft: `FwpmNetEventEnum0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventenum0) · [Microsoft: `FWPM_NET_EVENT_ENUM_TEMPLATE0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_enum_template0)
- For classify-drop and classify-allow records, it checks timestamp, nonzero filter/layer identifiers, required header flags, and exact raw AppID-blob SHA-256 against the already pinned target/non-target AppID identities. It exports only aggregate counts and state markers, never addresses, AppID bytes, user IDs, filter IDs, layer IDs, or raw payloads. The relevant event structure contains timestamp/type and classify records expose filter ID/layer ID. [Microsoft: `FWPM_NET_EVENT2`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event2) · [Microsoft: `FWPM_NET_EVENT_CLASSIFY_DROP2`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2) · [Microsoft: `FWPM_NET_EVENT_CLASSIFY_ALLOW0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_allow0)
- Hitting the 64-record cap is treated as inconclusive rather than a complete enumeration. API cleanup failure also prevents a success classification.

### Immutable observer source identity and compile-only result

| Field | Value |
|---|---|
| Source | `wfp_lab/CNG-WfpLab-A750P0G2-ReadonlyNetEventObserver-NotRun.cpp` |
| Git blob SHA-1 | `acfe81118a24859c0f4bde281149c5bdef68ead7` |
| SHA-256 reported by Windows CI | `866B34B81FA12F9B6F699C2C709BEC75D4C4227F18E551892561D04D064F44C9` |
| Source bytes | 16,725 |
| Executable SHA-256 | `C2F303C81983AB58722B6D1AADD2502EC4D05DBA321EF507370D90AF8FF72551` |
| Executable bytes | 289,792 |
| Artifact | `p0g2-readonly-observer`, ID `12898750053` |
| CI run | [40875904119](https://github.com/KleeCat/claude-network-guard/actions/runs/40875904119) |
| Artifact ZIP SHA-256 | `7411eb07a6ce0985528959ee3f8601b8f0b62ac2f1e105c3dac9be8284022dca` |
| Source/manifest verification | [Windows CI run](https://github.com/KleeCat/claude-network-guard/actions/runs/40875904119) |

The Windows Server 2022/MSVC job compiled the observer translation unit with `/W4 /WX /EHsc /std:c++17 /c`, linked a separate read-only executable, audited its import table against the forbidden WFP-write/network/process-launch API list, and uploaded the executable plus manifest. It emitted `P0G2_OBSERVER_COMPILE_ONLY_PASSED=True`, `P0G2_OBSERVER_LINKED_NOT_RUN=True`; `P0G2_CAP_REACHED_IS_INCONCLUSIVE=True`, and `P0G2_OBSERVER_FORBIDDEN_IMPORT_AUDIT_PASSED=True`. The Ubuntu job passed 176 static/approval/repository tests. The executable was subsequently run once through the pinned HOST launcher on the disposable offline Guest. The actual result is recorded in [A750P0G2 actual HOST/Guest result](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md).

### HOST launcher source identity

The guarded HOST launcher is `wfp_lab/A750P0G2-HOST-READONLY-EVENT-AVAILABILITY-PREFLIGHT.ps1`, SHA-256 `7F378DE436EB6E2800F8F78CA344B57528216A05ECA4EA3ADBD1E5C41879EFE3`, 25,431 bytes. Windows CI parsed its PowerShell syntax without executing it; a static test pins the exact bytes. It pins artifact run `40875904119`, checks the manifest's run ID and source identity, verifies the executable hash before Guest copy and again inside Guest, applies an independent host timeout, then reopens PowerShell Direct to verify Guest process absence/files and reruns the HOST VM isolation guard. The launcher was executed by the operator on 2026-10-30; see the actual-result record linked above.

### Execution limitation: do not launch the observer directly

The observer bounds its time window and record count, but its WFP/RPC calls are synchronous. It does **not** enforce an unconditional wall-clock deadline by itself. A compile pass cannot prove those calls will return promptly. Therefore do not launch this executable directly inside a Guest session. Before any Guest run, a separate HOST wrapper must:

1. pass the full pre-run VM/disk/checkpoint/adapter/DVD and original-lab guard;
2. verify the observer EXE's exact SHA-256 and expected Guest-local path;
3. launch it as a separate Guest process and collect only redacted standard output/error;
4. enforce a host-side wall-clock timeout independent of the observer process; on timeout, stop that exact process, record timeout/termination/cleanup status and never classify the run as successful;
5. close the PowerShell Direct session, re-run every HOST guard, and require all final invariants to pass before emitting a completion marker.

If the host cannot reliably terminate and confirm the Guest process or cannot re-establish the final isolation guard, abort before execution. This is a remaining wrapper requirement, not a reason to change WFP options or generate traffic.

The source's default classification is a capability result only. `AVAILABLE_FOR_FUTURE_CASE_REVIEW` means at least one pre-existing event had the minimum fields and matched one of the fixed AppID identities; it does not mean that the event came from a future experiment or that a filter caused a particular outcome. A future observer run must still be wrapped by the full HOST/Guest guard and must report current clock/timezone.

### Actual HOST/Guest result — 2026-10-30

The operator ran the exact pinned launcher and it completed successfully. See [the complete redacted result record](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md).

- Collection option: enabled.
- Keyword mask: `0`. Microsoft documents this as the default; it disables inbound multicast/broadcast event collection, while the default profile still collects outbound events and inbound unicast events. It does **not** mean all WFP event collection is disabled. No setting was changed. [Microsoft: `FwpmEngineSetOption0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginesetoption0) · [Microsoft: `FwpmEngineGetOption0`](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginegetoption0)
- The complete 30-minute window was `2026-10-30T00:10:52.324Z` through `2026-10-30T00:40:52.324Z`; enumeration returned `0` records.
- Terminal classification: `NO_USABLE_EXISTING_EVENTS`; no classify-drop/allow events, no correlatable target/non-target events, and no attribution claim.
- API cleanup, final Guest guard and final HOST isolation guard all passed. WFP policy writes, WFP option writes and network probes were all zero.

This proves only that the read-only net-event enumerator returned no records for that bounded window. It does not prove that all WFP telemetry sources are unavailable, nor does it justify changing the audit policy or event-collection options. A separate [P0G3 read-only review of already-existing Security-log WFP audit events](A750P0G3-SECURITY-AUDIT-AVAILABILITY-DESIGN-2026-10-30.md) is now designed and source-pinned. It inspects existing audit subcategory states and Security events 5152/5153/5156/5157 without changing audit policy; if settings are disabled or logs have no records, the correct result remains unavailable/inconclusive. No audit policy changes are authorized.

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

The actual P0G1 result is recorded in [A750P0G1 actual HOST/Guest result](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md). It confirms six proposed GUIDs are absent from two hash-verified historical snapshots; it does not replace a live pre-write collision query. The actual P0G2 result is recorded in [A750P0G2 actual HOST/Guest result](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md).

The original FIX11 candidate remains rejected as-is because its target path/hash do not match the tested target Probe, its provider/object schema is incomplete, and its deadline does not guarantee a hard 60-second active-state bound. The separate [corrected candidate source review](A750P0-CORRECTED-CANDIDATE-SOURCE-REVIEW-2026-10-29.md) records its source identity, default-only compile check and remaining writer blockers. The P0G2 observer is a separate read-only source draft; compile-only CI and later guarded Guest execution are separate gates.

The authorization manifest remains unchanged: `authorization.state=NOT_GRANTED`, `explicit_case_by_case_permission=false`, `automatic_execution_allowed=false`. Do not compile a writer-enabled build, invoke `--lab-apply`, create/delete/modify WFP objects, change diagnostic settings, or run active target/non-target cases until the human explicitly approves the exact reviewed scope through the approved authorization process.

**Status:** `P0G1_ACTUAL_PASS=True`; `P0G2_DESIGN_COMPLETE=True`; `P0G2_OBSERVER_SOURCE_SHA256=866B34B81FA12F9B6F699C2C709BEC75D4C4227F18E551892561D04D064F44C9`; `P0G2_OBSERVER_EXE_SHA256=C2F303C81983AB58722B6D1AADD2502EC4D05DBA321EF507370D90AF8FF72551`; `P0G2_OBSERVER_LINKED_NOT_RUN=True`; `HOST_LAUNCHER_SHA256=7F378DE436EB6E2800F8F78CA344B57528216A05ECA4EA3ADBD1E5C41879EFE3`; `P0G2_ACTUAL_RUN_COMPLETED=True`; `P0G2_RESULT=NO_USABLE_EXISTING_EVENTS`; `P0G2_EVENTS_ENUMERATED=0`; `P0G2_COLLECTION_ENABLED=True`; `P0G2_KEYWORD_MASK=0_DEFAULT`; `P0G2_HOST_GUEST_FINAL_GUARDS=True`; `EVENT_ATTRIBUTION_NOT_ESTABLISHED=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
