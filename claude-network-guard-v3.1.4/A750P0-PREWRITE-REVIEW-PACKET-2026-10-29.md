# A.7.32 P0 — Pre-write review packet (no authorization granted)

**2026-10-29 JST. REPOSITORY-ONLY REVIEW ARTIFACT. No WFP writer compiled/run, no WFP objects changed, no VM/network mutation.** This packet separates evidence that exists before a future experiment from facts that can only exist after a writer has run. It does not modify `a732_wfp_guest_approval_manifest.json` and does not grant permission.

## 1. Current authorization invariant

Manifest `a732_wfp_guest_approval_manifest.json` remains blob `177720f9a90addf2fb973d5d5367cced16152df7`, with `authorization.state=NOT_GRANTED`, `explicit_case_by_case_permission=false`, `automatic_execution_allowed=false`, and null decision token/scope digest/authorizing human. The pure-stdlib gate is designed to return `MANUAL_REVIEW_REQUIRED` at best; it never authorizes execution. Do not edit these authorization fields to make a test run.

## 2. Pre-write evidence now available

- Disposable offline Guest: Windows 11 Pro build 26300; exact Hyper-V VM ID `4fd64c9b-5e10-401a-a834-d3996200e315`; Guest physical NIC count 0; HOST VM adapter count 0; DVD ejected; original `CNG-WFP-Lab` remains Off with its original checkpoint unchanged.
- Recovery: immutable baseline checkpoint ID `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`; A746 restore drill proved a marker present before restore and absent afterward. Restore does not require Guest networking.
- Target synthetic Probe SHA-256: `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`, at Guest path `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`.
- Non-target synthetic Probe SHA-256: `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE`, kept separate from the target artifact.
- WFP AppID fingerprints are distinct: target `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802` (184 bytes); non-target `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2` (196 bytes).
- Synthetic no-rule L1 loopback baselines: target and non-target each passed the five fixed TCP/UDP IPv4/IPv6 cases; test listeners stopped and test ports released. This is baseline behavior only, not behavior under active WFP filters.
- Read-only WFP inventory: ALE_AUTH_CONNECT_V4 50 readable entries (8 BLOCK / 40 PERMIT / 2 OTHER); V6 74 (8 BLOCK / 64 PERMIT / 2 OTHER). These are counts, not filter attribution.
- A.7.50O2 captured two Guest-local WFP state XML snapshots. O3/O31 showed raw hash differences limited by path analysis to session `processid`, `sessionkey`, and root `timestamp`. O321 then verified canonical item-hash multisets equal across six policy collections: filters 498, providers 13, providercontexts 335, layers 99, callouts 90, sublayers 22; all changed-item counts 0. The netevents option fingerprint matched O2. No WFP writes/options writes or network probes occurred.
- O321 actual result: [A.7.50O321 record](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md). O322 then passed on the same snapshots: [O322 actual result](A750O322-CANONICAL-POLICY-STATE-DIGEST-RESULT-2026-10-29.md). Canonical aggregate policy-object digest (both snapshots): `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`; six per-section digests are recorded in the O322 result. This digest covers six policy-object collections plus the current read-only netevents option fingerprint, not all WFP runtime state.

## 3. Pre-write blockers — must be resolved before any writer is considered

1. **Immutable writer candidate does not match tested Probe identity.** FIX11 pins a different target SHA-256 (`CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E`) and expects `%TEMP%\CNG-Lab\CNG-LabProbe.exe`; the actual tested target is under `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild`. The old candidate must fail closed. A new candidate must be independently reviewed and pinned; never silently substitute a hash/path.
2. **Exact WFP object schema remains unresolved.** FIX11 creates a sublayer GUID at runtime and lets BFE assign filter keys; it does not create a provider, while the current manifest expects provider, sublayer, and filter GUIDs in the planned object manifest. A reviewed schema must state which objects are created, which identifiers can only be returned post-write, and how collisions are preflighted. Do not fabricate future filter IDs.
3. **Address-rule coverage is outside the current L1 scope.** FIX11's `127.0.0.2` address condition is not exercised by the current Probe, which permits only exact `127.0.0.1` and `::1`. Any expanded loopback address needs separate scope review and permission; it cannot be silently added.
4. **Active and recovery matrix has not been run.** A future harness needs independent synthetic listeners alive during target and non-target tests, target behavior while rules are active, non-target behavior against the same endpoints, behavior after dynamic-session close, listener/port cleanup, and failure-path cleanup.
5. **Independent WFP event attribution is a scope conflict.** The current manifest requires `independently_correlated_filter_event_evidence`, while `netevents_or_capture_option_changes_allowed=false`. Do not change WFP diagnostic options or audit settings implicitly. Either obtain separate explicit permission for a precisely bounded event-observation method, or review a revised claim/schema that does not claim independent WFP event attribution.
6. **Baseline digest field semantics need schema review.** O321 proves the six policy-object collection multisets are equal, and O322 now exports aggregate digest `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473` for those six collections plus the current read-only netevents option fingerprint. It is not a hash of every byte or every runtime component of WFP state; the schema owner must explicitly decide whether this narrower digest is acceptable for `rollback.baseline_guest_wfp_state_hash`. Do not set the manifest field before that decision. A recovery digest can only be collected after a future approved experiment and must not be fabricated now.
7. **Clock/timezone and case-specific plan fields must be frozen.** Record the actual Guest clock/timezone at preflight, exact baseline case evidence, reviewed fixture hash, target/non-target AppIDs, expected layer, provider/sublayer schema, and planned exact object manifest against the exact immutable candidate.

## 4. Post-write facts — intentionally not populated in P0

The following cannot be truthfully supplied before a writer runs: active filter readback evidence; independently correlated filter event evidence; recovered case evidence; recovered non-target evidence; recovery WFP state digest; BFE-issued filter IDs if keys are not preassigned. These remain P1/post-experiment evidence and must not be fabricated to satisfy the current all-in-one gate.

## 5. Exact human approval boundary

Before any active WFP experiment, the human must explicitly approve a case-specific scope naming: the exact reviewed writer source SHA-256; exact target executable path/hash/AppID; exact object schema and identifier strategy; fixed test endpoints and whether `127.0.0.2` is in scope; target/non-target cases; event evidence method (or explicit no-attribution claim); canonical baseline/recovery digest semantics; maximum dynamic session duration of 60 seconds; abort and cleanup conditions; and the independent HOST/Guest guards. The approval must be recorded through the approved authorization process, not inferred from silence or prior approval for L1 loopback baselines.

Until that approval exists, do not compile a writer-enabled build, invoke `--lab-apply`, add/remove any WFP object, change WFP diagnostics, or modify the VM/network. The next allowed action is repository-only P0 review and schema/scope resolution. Any active WFP writer remains prohibited until the case-specific approval is explicitly recorded.

**Status:** `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL=True`; `A750O322_DIGEST=5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `WFP_WRITER_CANDIDATE_NOT_READY=True`; `PRODUCTION_NO_GO=True`.
