# A750 P0 — Corrected candidate source review record

**2026-10-30 JST. SOURCE-ONLY DRAFT. DEFAULT READ-ONLY CONFIG COMPILE-ONLY PASSED; WRITER NOT COMPILED OR RUN. Production NO-GO.**

This record describes the current independently named candidate draft. It does not replace immutable FIX11, does not change the A732 authorization manifest, and does not authorize a writer build or active experiment.

## Immutable source identity

| Field | Value |
|---|---|
| Source | `wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady.cpp` |
| Git blob SHA-1 | `ce6486fed9bd09ae54a593f97eb52cd10ce33fbf` |
| SHA-256 | `375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288` |
| Size | 54,870 bytes |
| Immutable FIX11 retained separately | SHA-256 `FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596` |
| Approval manifest retained separately | SHA-256 `2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34` |

## Source changes drafted

- Replaced the stale `%TEMP%\\CNG-Lab\\CNG-LabProbe.exe` path and old EXE pin with fixed LOCALAPPDATA target/non-target paths and their separately pinned EXE SHA-256 values.
- Added exact target/non-target WFP AppID byte lengths and SHA-256 fingerprints; the hash routine operates on the raw `FWP_BYTE_BLOB` bytes.
- Opened both exact EXE files with `FILE_SHARE_READ` only and retained those handles through the writer call; path checks reject non-local paths and reparse-point ancestors.
- Added the six proposed stable Provider/Sublayer/Filter GUIDs, typed WFP collision queries that accept only the exact object-type NOT_FOUND codes, and a provider-before-sublayer-before-filter transaction draft.
- Added Provider/Sublayer/Filter readback fields and an independent read-only post-close absence check for all six keys.
- Changed the active case loop to abort on the first behavior mismatch and moved the cooperative elapsed-time origin before engine open.
- Added a top-level compile-time barrier: any build defining `CNG_ENABLE_LAB_APPLY` fails with `CNG_A750P0_WRITER_NOT_READY`.

## Actual source-only validation

GitHub Actions latest validation run [40876494994](https://github.com/KleeCat/claude-network-guard/actions/runs/40876494994):

- Ubuntu static-contract job: **176 tests passed**, including corrected-candidate, observer, HOST launcher, A732 gate and A73 repository guardrail contracts.
- The approval gate returned `BLOCKED_PENDING_PREFLIGHT`, listed 18 missing fields, and stated human review is never automatic execution.
- Windows Server 2022/MSVC compiled the **default read-only configuration only** with `/W4 /WX /EHsc /std:c++17 /c`, parsed the HOST launcher without executing it, linked the separate P0G2 observer, verified source/executable/run-ID bindings in the artifact manifest, and audited the import table.
- `CNG_ENABLE_LAB_APPLY` and `CNG_ACK_LAB_BUILD` were not defined for the candidate. No writer binary was linked or run. The P0G2 observer was separately linked, import-audited, and then executed only in read-only mode under the pinned HOST launcher; its actual result is recorded in [A750P0G2 actual HOST/Guest result](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md). No WFP policy/option write or network probe occurred.

The read-only compile checks only the default preprocessor branch. It does **not** syntax-check or validate the writer branch and must not be described as writer compilation.

## Remaining hard blockers — why the compile barrier stays

1. **Three-phase matrix incomplete.** The draft still has the original active-target five-case loop; it does not implement the full baseline target/non-target, active target/non-target, and recovered target/non-target 30-call matrix against the same independently managed listeners. It also does not yet validate the exact identity-specific output markers and transport-specific WSA errors required by the correction spec.
2. **Hard deadline not established.** The timer is now started before engine open and the output is explicitly labelled cooperative, but synchronous pipe I/O and WFP/RPC calls can block past the deadline. There is no independent supervisor proving session/object disappearance within an unconditional hard 60-second bound.
3. **Failure-path recovery not complete.** The success path closes the dynamic session and performs independent key-absence checks, but exceptions during active probes do not yet route through a unified abort/close/absence-evidence state machine with all original and cleanup errors preserved.
4. **Runtime evidence remains absent.** The candidate has not been compiled in writer mode, run, or tested against WFP. The P0G1 result only searched the two pinned historical XML snapshots; an approved run would still need current live object-key collision checks before any write.
5. **Passive event attribution unavailable on the actual disposable Guest.** Actual P0G2 read-only WFP net-event enumeration (collection enabled, mask 0) returned zero records in its 30-minute window. Actual P0G3 read-only inspection then *completed successfully*: Filtering Platform Connection and Packet Drop audit subcategories each `NONE`; Security log enabled, 3,206 total log records, but zero Security event IDs 5152/5153/5156/5157 in its fully queried 30-minute window. No raw event fields exported; no audit policy, WFP, VM or network mutations; final isolation guards passed. This closes the passive-*availability* check, **not independent filter attribution**. Audit-policy enablement, WFP diagnostic-option changes, active traffic/writes or relaxing the evidence claim are separate unapproved scope decisions. See [final P0G3 evidence](A750P0G3-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md) and [decision gate](A750P0G3-EVIDENCE-DECISION-GATE-2026-10-30.md).
6. **Schema/approval decisions remain open.** The meaning of the O322 aggregate digest for the baseline manifest field still requires explicit schema-owner acceptance. The human must approve the exact reviewed candidate hash, object schema, cases, event-evidence claim, recovery plan and time-bound guarantee through the approved process.

The candidate source remains compile-blocked until these implementation/review gaps are resolved. Do not remove the barrier merely to make the build pass.

**Status:** `CANDIDATE_SOURCE_AUTHORED=True`; `SOURCE_SHA256=375F6EFFF5352F1C0DC7F1307221E29A673B3184C9A955D20C896F0C30888288`; `STATIC_TESTS=176_PASS`; `READONLY_DEFAULT_COMPILE_ONLY=PASS`; `WRITER_COMPILED=False`; `WRITER_EXECUTED=False`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
