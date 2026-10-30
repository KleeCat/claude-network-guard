# A.7.32 P0 — Proposed case scope and WFP object schema (DRAFT, NOT APPROVED)

**Repository-only design artifact. No WFP writer has been compiled or run. No authorization is granted by this document.** The active experiment remains blocked until the immutable candidate is corrected, the schema is reviewed, baseline GUID collision preflight is clean, and explicit case-specific human approval is recorded.


## Actual P0G3 result — P0 evidence gate resolved, attribution not resolved

On 2026-10-30 at 09:07:50 UTC, the operator's immutable-source-pinned, read-only HOST/Guest P0G3 check **completed**. Auditpol confirmed Filtering Platform Connection=`NONE` and Packet Drop=`NONE`; Security log enabled with 3,206 total records, while the completed 30-minute 5152/5153/5156/5157 query enumerated zero target events. No Guest traffic/probe was generated, and no audit, WFP, host or VM state was changed. Guest physical NICs remained zero; final guards passed.

This **supersedes the historical sentence below** saying that the P0G3 HOST run had not yet occurred. P0G3 passive availability is verified; independent event attribution remains unproven. Continue source-only matrix, cleanup and hard-deadline design, without modifying the unapproved authorization manifest or compiling/executing a writer. Record a separately scoped human decision before any audit-policy change, event-evidence waiver or active filter test. [Actual result](A750P0G3-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md) · [Decision gate](A750P0G3-EVIDENCE-DECISION-GATE-2026-10-30.md).


## 1. Exact disposable environment and prior evidence

- Guest VM ID: `4fd64c9b-5e10-401a-a834-d3996200e315`; Windows 11 Pro build `26300.9457`; Guest physical NICs=0; HOST VM adapters=0; DVD ejected.
- Immutable baseline checkpoint: `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`; original `CNG-WFP-Lab` remains Off with checkpoint `ab477f2d-9128-49e1-925b-4986a78e5d5b`.
- Baseline restore rehearsal passed: pre-restore marker existed and post-restore marker was absent; restore does not require Guest networking.
- Baseline canonical policy-object digest (O322): `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`. This covers six policy-object collections plus current read-only netevents option fingerprint; it is not a full WFP-state byte hash.

## 2. Immutable FIX11 candidate — rejected for this case as-is

- Source: [`wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp`](wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp)
- Git blob SHA-1: `d555ac96a2cd4238267ff9ebbc0f75210f44a167`; SHA-256: `FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596`; size 41,847 bytes.
- It pins target SHA-256 `CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E` and derives `%TEMP%\CNG-Lab\CNG-LabProbe.exe`.
- Actual previously tested target is `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`, SHA-256 `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`; target AppID fingerprint SHA-256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802` (184 bytes).
- Actual non-target is `%LOCALAPPDATA%\CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe`, SHA-256 `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`; non-target AppID fingerprint SHA-256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2` (196 bytes).
- FIX11 must not be built with its writer macro or run unchanged. A corrected candidate needs its own immutable source hash and a fresh review.

## 3. Proposed object schema (IDs are proposals, not yet collision-checked)

To align with the manifest's requirement for named provider/sublayer and an exact object manifest, the proposed corrected candidate would create only the following objects inside one dynamic WFP engine session:

| Object | Proposed stable GUID | Purpose |
|---|---|---|
| Provider | `A7503220-7A32-4D00-8000-000000000001` | Namespaced lab-owned objects; no provider contexts or callouts |
| Sublayer | `A7503220-7A32-4D00-8000-000000000002` | Lab sublayer, linked to the provider, low weight `0x100` |
| Filter 1 | `A7503220-7A32-4D00-8000-000000000011` | `ALE_AUTH_CONNECT_V4`, target AppID, remote IPv4 address `!= 127.0.0.1`, hard BLOCK |
| Filter 2 | `A7503220-7A32-4D00-8000-000000000012` | `ALE_AUTH_CONNECT_V4`, target AppID, remote port `!= 7898`, hard BLOCK |
| Filter 3 | `A7503220-7A32-4D00-8000-000000000013` | `ALE_AUTH_CONNECT_V4`, target AppID, IP protocol `!= TCP`, hard BLOCK |
| Filter 4 | `A7503220-7A32-4D00-8000-000000000014` | `ALE_AUTH_CONNECT_V6`, target AppID, any IPv6 remote endpoint, hard BLOCK |

All GUIDs above remain proposed stable identifiers. The actual P0G1 read-only preflight found zero occurrences for all six GUIDs in both pinned historical snapshots. This does not prove absence from current live WFP state immediately before a future write; any separately approved writer must independently recheck current object-key collisions before any write. Numeric BFE filter IDs are post-write facts and must only be recorded after readback; do not invent them in the planned manifest. The writer must set `filterKey`, `providerKey`, and `subLayerKey` explicitly, create the provider before dependent objects, and use a transaction plus a dynamic session. No persistent/boottime filters, no `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, no provider contexts, no callouts, and no global firewall-profile changes.

## 4. Proposed test scope — synthetic loopback only

- Target process: exact path/hash/AppID above; non-target process: exact separate path/hash/AppID above. No real Claude, Clash, WSL, ChatGPT, external destination, DNS resolution, or external egress.
- Fixed endpoints: IPv4 `127.0.0.1` TCP port `7898` is the one expected-success case. Negative target cases: `127.0.0.1:7899` TCP, `127.0.0.1:7898` UDP, `::1:7898` TCP, `::1:7898` UDP.
- A separate loopback listener set must remain available during both target and non-target tests. The non-target must be tested against the same endpoint matrix while target filters are active, and both executables must be retested after dynamic-session closure.
- The proposed filter's address condition also blocks other IPv4 addresses, including `127.0.0.2`, but the current tested Probe and this draft's case matrix do not exercise that address. No claim about `127.0.0.2` is permitted unless a separate case is reviewed and approved.
- Required maximum active dynamic-session duration: 60 seconds, **not yet demonstrated by FIX11**. Each probe ceiling is 8 seconds, subject to a smaller remaining overall budget. Ten active target/non-target cases therefore cannot all consume their maximum timeout. A supervisor must begin timing no later than commit and abort before the budget is exhausted; unrun cases are incomplete, never passed. On any mismatch, readback error, timer expiry or isolation failure, stop further probes and close the dynamic session, then independently check exact object absence and listener/port cleanup. The older checkpoint is a last-resort recovery route; it predates the installed toolchain and later evidence, so restoring it also discards that later Guest state.

## 5. Two unresolved schema/claim decisions

1. **Baseline field semantics:** O322 digest is the canonical six-collection policy-object fingerprint plus the current netevents option fingerprint, not full WFP runtime state. Recommended: introduce a clearly named `baseline_guest_policy_object_digest` field in a reviewed schema revision and keep `baseline_guest_wfp_state_hash` null unless the schema owner explicitly accepts the narrower meaning. The approval manifest must not be edited automatically.
2. **Independent event attribution:** keep the existing evidence requirement and the ban on changing diagnostic options. First prepare a bounded independent reader for events already collected under existing settings, with typed option readback and exact time/AppID/protocol/address/port/filter/layer correlation. Actual P0G2 read-only inspection found collection enabled, keyword mask `0`, and zero WFP net-event records in the bounded 30-minute window; API cleanup and final HOST/Guest guards passed. Keyword mask `0` is the default disabling only inbound multicast/broadcast collection; it does not disable outbound or inbound-unicast collection. No filter event attribution is available from this run. A separately scoped [P0G3 read-only Security-log audit check](A750P0G3-SECURITY-AUDIT-AVAILABILITY-DESIGN-2026-10-30.md) was source-pinned and statically validated, but follow-up review found that the initial observer selected the final auditpol CSV column (exclusion setting) instead of the inclusion setting. A corrected parser now selects the documented inclusion column by ordinal position and validates the subcategory GUID; corrected-source CI [41019455756](https://github.com/KleeCat/claude-network-guard/actions/runs/41019455756) passed 190 Ubuntu tests and Windows PowerShell parser checks. The HOST launcher itself has not run. The next step is a guarded read-only HOST/Guest check; the operator must run the local PowerShell launcher and enter the disposable Guest administrator credential. If audit is disabled or the log is empty, report unavailable/inconclusive. Do not enable settings or substitute filter readback for event attribution. A later change to observation settings or to the required claim needs a separate explicit decision. The [phase and claim review](A750P0-EVIDENCE-PHASE-AND-CLAIM-REVIEW-2026-10-29.md) defines the proposed split without modifying the current manifest.

## 6. Pre-write blockers and human gate

- P0G1 actual HOST/Guest collision preflight has passed against both pinned historical Guest snapshots: all six proposed GUIDs had zero occurrences and final isolation guards passed. This does not establish absence from live WFP state at a future write time. See [actual P0G1 result](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md).
- Corrected writer source has not been authored, hash-pinned, compiled, or run. Repository-only source preparation and review can proceed under the continuing task authorization; this does not approve a writer-enabled build or execution. The concrete [FIX11 correction specification](A750P0-FIX11-CORRECTION-SPEC-2026-10-29.md) freezes the proposed implementation changes and outstanding runtime requirements. Any executable candidate must be independently reviewed and pinned before a case-specific approval request.
- Manifest `a732_wfp_guest_approval_manifest.json` remains blob `177720f9a90addf2fb973d5d5367cced16152df7`, `authorization.state=NOT_GRANTED`, `explicit_case_by_case_permission=false`, `automatic_execution_allowed=false`.
- This draft is not approval. No `--lab-apply`, no WFP writes, no WFP diagnostic-option changes, no VM/network mutations.

**Status:** `A750O322_DIGEST_RECORDED=True`; `P0G1_ACTUAL_PASS=True`; `P0G2_ACTUAL_RUN_COMPLETED=True`; `P0G2_RESULT=NO_USABLE_EXISTING_EVENTS`; `P0G2_EVENTS_ENUMERATED=0`; `PROPOSED_GUIDS_ABSENT_FROM_TWO_PINNED_SNAPSHOTS=True`; `LIVE_GUID_COLLISION_CHECK_PENDING=True`; `FIX11_REJECTED_AS_IS=True`; `CORRECTED_CANDIDATE_DRAFT_AUTHORED=True`; `WRITER_MODE_COMPILE_BLOCKED=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.


## 2026-10-30 P0G3 post-failure repair (repository-only)

The operator's actual read-only P0G3 result was `UNAVAILABLE_OR_INCONCLUSIVE / READ_ONLY_QUERY_FAILED`. The previous script initialized Security-log flags to false/zero, which cannot be treated as observations after auditpol fails. The subsequent branch tip also contained accidentally duplicated/incomplete script fragments and could not be trusted even though an earlier CI run passed. The repaired observer is pinned by a fresh commit and SHA-256; `UNKNOWN` now represents unobserved metadata, and diagnostic stage/error output is allowlisted. The HOST launcher checks classification/count consistency and does not infer event attribution. No audit policy, WFP, VM, or network write is authorized; `authorization.state=NOT_GRANTED`; production NO-GO. CI results must be attached separately after this commit is tested. Do not run the old pinned HOST launcher.
