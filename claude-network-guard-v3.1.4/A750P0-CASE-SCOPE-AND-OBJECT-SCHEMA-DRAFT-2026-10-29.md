# A.7.32 P0 — Proposed case scope and WFP object schema (DRAFT, NOT APPROVED)

**Repository-only design artifact. No WFP writer has been compiled or run. No authorization is granted by this document.** The active experiment remains blocked until the immutable candidate is corrected, the schema is reviewed, baseline GUID collision preflight is clean, and explicit case-specific human approval is recorded.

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

All GUIDs above are proposed stable identifiers only. O323 must verify they do not occur in either pinned baseline XML before the schema is finalized. The active-time writer must independently recheck object-key collisions against current WFP state before any write. Numeric BFE filter IDs are post-write facts and must only be recorded after readback; do not invent them in the planned manifest. The writer must set `filterKey`, `providerKey`, and `subLayerKey` explicitly, create the provider before dependent objects, and use a transaction plus a dynamic session. No persistent/boottime filters, no `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`, no provider contexts, no callouts, and no global firewall-profile changes.

## 4. Proposed test scope — synthetic loopback only

- Target process: exact path/hash/AppID above; non-target process: exact separate path/hash/AppID above. No real Claude, Clash, WSL, ChatGPT, external destination, DNS resolution, or external egress.
- Fixed endpoints: IPv4 `127.0.0.1` TCP port `7898` is the one expected-success case. Negative target cases: `127.0.0.1:7899` TCP, `127.0.0.1:7898` UDP, `::1:7898` TCP, `::1:7898` UDP.
- A separate loopback listener set must remain available during both target and non-target tests. The non-target must be tested against the same endpoint matrix while target filters are active, and both executables must be retested after dynamic-session closure.
- The proposed filter's address condition also blocks other IPv4 addresses, including `127.0.0.2`, but the current tested Probe and this draft's case matrix do not exercise that address. No claim about `127.0.0.2` is permitted unless a separate case is reviewed and approved.
- Maximum active dynamic-session duration: 60 seconds. Each probe timeout: 8 seconds. On any mismatch, readback error, timer expiry, or isolation failure, stop further probes, close the dynamic session, verify listener/port cleanup, then rely on the separately rehearsed offline checkpoint restore if necessary.

## 5. Two unresolved schema/claim decisions

1. **Baseline field semantics:** O322 digest is the canonical six-collection policy-object fingerprint plus the current netevents option fingerprint, not full WFP runtime state. Recommended: introduce a clearly named `baseline_guest_policy_object_digest` field in a reviewed schema revision and keep `baseline_guest_wfp_state_hash` null unless the schema owner explicitly accepts the narrower meaning. The approval manifest must not be edited automatically.
2. **Independent event attribution:** current manifest expects `independently_correlated_filter_event_evidence`, but also has `netevents_or_capture_option_changes_allowed=false`. Recommended safe default: do not change WFP diagnostic options; revise the claim/evidence schema to require exact active-filter readback plus synthetic target/non-target behavior, but not claim independently correlated WFP event attribution. This revision itself requires explicit schema-owner approval. If event attribution remains mandatory, a separately approved, bounded observation method is required before the test.

## 6. Pre-write blockers and human gate

- P0G1 read-only collision check against both existing snapshots has not run yet; exact launcher: [script](wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1), Git blob `6e4cab080a23c79a4b37d2a4e9ba3c20391fd0f8`, SHA-256 `9054A183405C0B0B05986682390A6F983876AE71A1A14AD6F8C24F593FB23EE0`, size 8,610 bytes; [plan](A750P0G1-BASELINE-GUID-COLLISION-PREFLIGHT-2026-10-29.md).
- Corrected writer source has not been authored, hash-pinned, compiled, or run; that work must not start until the object schema and the two decisions above are accepted.
- Manifest `a732_wfp_guest_approval_manifest.json` remains blob `177720f9a90addf2fb973d5d5367cced16152df7`, `authorization.state=NOT_GRANTED`, `explicit_case_by_case_permission=false`, `automatic_execution_allowed=false`.
- This draft is not approval. No `--lab-apply`, no WFP writes, no WFP diagnostic-option changes, no VM/network mutations.

**Status:** `A750O322_DIGEST_RECORDED=True`; `PROPOSED_GUIDS_NOT_COLLISION_CHECKED=True`; `FIX11_REJECTED_AS_IS=True`; `CORRECTED_WRITER_NOT_AUTHORED=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
