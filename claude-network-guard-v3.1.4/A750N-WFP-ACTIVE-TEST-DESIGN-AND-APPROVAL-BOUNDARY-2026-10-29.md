## A.7.50O322 actual PASS — aggregate canonical baseline digest available

O322 was actually run against the same two pinned snapshots. All six expected collection counts and item-hash multisets matched. Aggregate canonical policy-object digest (both snapshots): `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`; per-section hashes and full safety readback are in [O322 actual result](A750O322-CANONICAL-POLICY-STATE-DIGEST-RESULT-2026-10-29.md). This digest covers six policy-object collections plus the current read-only netevents option fingerprint, not all WFP runtime state; schema owner review is required before using it for `baseline_guest_wfp_state_hash`.

The actual HOST/Guest P0G1 read-only GUID collision preflight has now passed. See [P0G1 actual result](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md): six proposed GUIDs each had zero occurrences in both hash-verified historical snapshots; WFP engine remained unopened; policy/option writes, network probes and Guest file changes were all zero; final isolation guard passed. This resolves the historical-snapshot check, not a live collision check at future write time. The corrected writer candidate and bounded read-only P0G2 observer have since been prepared and reviewed. P0G2 has now actually run: collection enabled, keyword mask `0`, but zero WFP net-event records in the sampled 30-minute window. See [actual P0G2 result](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md). The separate P0G3 read-only Security-log WFP audit observer and HOST launcher are now source-pinned and validated by 189 static/approval/repository tests and Windows PowerShell parser checks. The next human action is one guarded P0G3 read-only run; it will not enable audit policy, change Security-log settings, change WFP or generate traffic. No audit policy change is authorized. The candidate is not ready; manifest remains `NOT_GRANTED`; no writer-enabled compile/run or WFP mutation is authorized.

---

## A.7.50O321 actual PASS — read-only policy-object consistency gate closed

O321 was actually run. Expected counts matched and all six canonical policy-object item-hash multisets were equal: filters 498, providers 13, providercontexts 335, layers 99, callouts 90, sublayers 22; changed-item occurrences were 0 for every section. Both pinned snapshots were 1,782,883 bytes, netevents option fingerprint matched O2, Guest physical NICs=0, original failure evidence preserved, and final HOST guard passed. No WFP policy/option writes or network probes occurred. See [actual O321 evidence](A750O321-POLICY-OBJECT-DIFF-RECOVERY-2026-10-29.md).

This closes the two-snapshot read-only policy-object consistency check only. It does not prove active filter attribution, target blocking, non-target pass-through under active filters, rollback behavior, or production leak prevention. O322's reusable canonical digest is now recorded; the P0 pre-write review packet is [here](A750P0-PREWRITE-REVIEW-PACKET-2026-10-29.md). Authorization remains `NOT_GRANTED`; production NO-GO.

---

## A.7.50O31 actual PASS — path-level differences isolated to session metadata and capture timestamp

Actual O31 output: both snapshots are 1,782,883 bytes; raw hashes differ, but structure hash matches `BCCE78889F7A88DF80747D432CBB0849D2E7BDCEFA3962C7E178B800019C7D10`, with 37,201 total elements and identical section counts (filters 498; providers 13; providercontexts 335; layers 99; callouts 90; sublayers 22). Exact changed paths are `wfpstate/sessions/item/processid`, `wfpstate/sessions/item/sessionkey`, and `wfpstate/timestamp`, two changed occurrences each; attribute-value path changes=0. The netevents option fingerprint matched O2. Guest NICs=0; no WFP writes or probes; original failure directory preserved; final HOST guard passed.

This supports the session/capture-metadata explanation but does not establish equality of every policy object. O32 subsequently ran and aborted after missing nested filters/callouts. O321 subsequently passed the corrected per-object comparison, and O322 supplied the aggregate digest above. Neither script needs to be rerun for this continuation. No WFP mutation authorization; production NO-GO.

---
## Historical O2 result and initial O3 preparation (O3/O31 since completed)

Actual A.7.50O2 completed two state captures and the final HOST/Guest isolation guard. The raw hashes differ (`291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579` and `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`), while the XML fragment scan succeeds. The old counters incorrectly searched for literal `filter/provider/sublayer/callout` element names and returned 0; this does not mean the WFP state has no filters. The `netevents` option fingerprint stayed stable, Guest physical NICs=0, and no WFP writes or network probes occurred.

O3 and O31 were subsequently executed against the two existing snapshots and produced the actual path-level change evidence above. The corrected O321 comparison and O322 digest have since passed, as recorded above. The original failure and O2 evidence remain preserved; WFP mutation authorization is still `NOT_GRANTED`, production NO-GO.

---

Actual operator transcript: HOST preflight passed; original A.7.50O stopped at `XmlDocument.Load` with `multiple root elements` (line 48194 position 2), before completing two-snapshot comparison and final HOST guard. Its old Guest evidence directory is preserved. The original script must not be rerun.

A.7.50O2 was subsequently executed: both pinned snapshots were captured and the final isolation guard passed, but literal element counters returned zero and the overall diagnostic aborted. Prepared [A.7.50O3 analysis record](A750O3-READONLY-SNAPSHOT-DIFF-ANALYSIS-PREPARED-2026-10-29.md) and [pinned script](wfp_lab/A750O3-HOST-READONLY-SNAPSHOT-DIFF-ANALYSIS.ps1) to analyze the existing XML without another capture. No WFP mutation is involved; A.7.32 authorization remains `NOT_GRANTED`, production NO-GO.

---
## Historical record: A.7.50O2 XML fragment recovery (executed; overall diagnostic stopped on old counter logic)

原 A.7.50O 实际运行已通过 HOST 预检，但 `XmlDocument.Load` 因 WFP 状态文件含多个根元素而失败；第二份快照和最终 HOST guard 未完成。原 Guest 证据目录 `%LOCALAPPDATA%\CNG-A750O-WfpStateStability` 保留，原脚本不得重跑。

历史阶段记录：A.7.50O2 生成两份快照，O3/O31 完成差异分析，O32 因嵌套集合计数不匹配而安全中止；O321 随后已实际通过六类策略对象多重集比较。O322 此后已实际通过；当前安全操作是修正并经 PS5.1/7 合成验证的 P0G1 只读预检。WFP writer 仍未授权，生产 NO-GO。
# A.7.50N — WFP active-filter test design review after actual L1 + AppID identity PASS

**2026-10-29 JST. STATIC REVIEW ONLY. No WFP writer compiled/run, no filter/provider/sublayer writes, no audit/netevents changes, no VM/host mutation. A.7.32 authorization remains `NOT_GRANTED`; production NO-GO.**

## 1. Verified evidence now available

- A.7.50H target synthetic loopback baseline: five local TCP/UDP IPv4/IPv6 cases passed, test server stopped and test ports released.
- A.7.50L independently compiled non-target synthetic executable: five local TCP/UDP IPv4/IPv6 baseline cases passed; Guest physical NIC=0; original target EXE hash unchanged; listener stopped and ports released; HOST exact VM/checkpoint isolation guard passed.
- A.7.50M actual WFP AppID readback: target AppID SHA256 `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802` (184 bytes); non-target AppID SHA256 `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2` (196 bytes). Hashes are distinct. No filter enumeration, filter write, or network probe in this stage.
- A.7.50I/I2 read-only WFP layer counts and final isolation guard passed: V4 50 readable entries (8 BLOCK / 40 PERMIT / 2 OTHER), V6 74 (8 BLOCK / 64 PERMIT / 2 OTHER). These are count snapshots, not full state hashes or filter attribution.

Evidence links: [A.7.50L actual test](A750L-NONTARGET-LOOPBACK-L1-SCOPE-AND-EVIDENCE-2026-10-29.md), [A.7.50M actual AppID readback](A750M-READONLY-DUAL-APPID-FINGERPRINT-PREPARED-2026-10-29.md), [A.7.50I/I2 actual read-only inventory](A750I-GUEST-WFP-ALE-READONLY-BASELINE-PREPARED-2026-10-29.md).

## 2. Existing FIX11 candidate cannot be executed as-is

Reviewed source `wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp`, Git blob `d555ac96a2cd4238267ff9ebbc0f75210f44a167`, source-only. It remains a prototype, not a reviewed or approved writer candidate.

1. **Target hash mismatch:** FIX11 hard-pins `CC4EEAFACCE5BAF68C19EE40F30CF79F256F033E08C7F5EBB9136244350F061E`; the actual tested target EXE is `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF`. It must fail closed; do not change the pin without a separately frozen/reviewed candidate.
2. **Target path mismatch:** FIX11 expects `%TEMP%\CNG-Lab\CNG-LabProbe.exe`; the actual pinned target is `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe`. The WFP AppID depends on the executable path. If a future candidate uses another path, recompute/read back its AppID fingerprint and hash-pin the exact file there.
3. **Target address rule is not exercised by current Probe:** FIX11 has a BLOCK condition for IPv4 remote address other than `127.0.0.1`, but current `CNG-LabProbe.cpp` rejects every address except exact `127.0.0.1` and `::1` before Winsock. Testing that rule would require a separately reviewed target stub and a loopback endpoint such as `127.0.0.2`; this expands the earlier exact L1 scope (`127.0.0.1` and `::1`) and requires a new explicit scope decision. Do not silently add it.
4. **Listener missing during RuleActive:** FIX11 itself does not start the synthetic server. The earlier L1 test server is stopped at the end of A.7.50H/L. Without active listeners on all tested local endpoints, a failed connection could be caused by no listener rather than WFP. A future test harness must keep an independent synthetic listener alive at each test endpoint for the entire active/recovery matrix and close it in `finally`.
5. **No active non-target matrix:** FIX11 only launches the target Probe during RuleActive. The non-target baseline from A.7.50L is valuable, but it must also run against the same live endpoints while the target-only filters are active, and again after dynamic-session close.
6. **No independent classify event attribution:** FIX11's own source says connection failure alone is not WFP attribution. It reads its four filters back, but the current manifest requires `independently_correlated_filter_event_evidence`. The manifest freezes `netevents_or_capture_option_changes_allowed=false`. No WFP diagnostic capture, global netevents setting, or audit change is authorized. First evaluate a bounded independent reader of events already collected under existing settings; the current Guest's WFP net-event collection state and read access were measured: collection is enabled, keyword mask is the documented default `0`, and enumeration returned zero records in the 30-minute window. This does not establish Security-log audit availability, nor any filter attribution. The ban on option changes does not inherently prevent such reads. If read-only evidence is unavailable, keep attribution incomplete; any settings change or narrower claim needs a separate specific decision. See the [evidence-phase and claim review](A750P0-EVIDENCE-PHASE-AND-CLAIM-REVIEW-2026-10-29.md). Do not change WFP options implicitly.
7. **Object identity / manifest mismatch:** the prototype generates a sublayer GUID with `UuidCreate`, lets BFE assign filter GUIDs (it records numeric filter IDs), and creates a sublayer but no provider. The A.7.32 object manifest expects provider, sublayer, and filter GUIDs in advance. A new candidate needs a reviewed exact object schema (including whether a provider is in scope), deterministic unique GUIDs and preflight collision checks, or a separately reviewed schema revision. Do not invent post-execution IDs in preflight fields.
8. **Historical policy digest available; future baseline/recovery not yet measured:** O321/O322 now establish equal canonical policy-object collections and a reusable narrow historical digest. This supersedes the earlier lack of any state-content comparison. The digest is not full WFP runtime state, and no active experiment or recovery has occurred; its mapping into the legacy hash fields still needs a reviewed semantic decision. A future run requires fresh immediate before/after evidence with raw snapshots kept Guest-local.

## 3. Test matrix that a future candidate must support

The intended narrow behavior in the current FIX11 source is four temporary app-ID-specific BLOCK filters: (a) IPv4 address not equal to `127.0.0.1`, (b) IPv4 port not equal to `7898`, (c) IPv4 protocol not TCP, and (d) all IPv6 for the target AppID. Within each filter, conditions are ANDed. This is source design, not tested WFP behavior.

| Synthetic target, while filters active | Expected | Required control |
|---|---|---|
| TCP4 `127.0.0.1:7898` | ALLOW | A live independent TCP listener at that endpoint |
| TCP4 `127.0.0.1:7899` | BLOCK | Live listener, so baseline connection would succeed |
| UDP4 `127.0.0.1:7898` | BLOCK | Live UDP listener, so baseline datagram response is available |
| TCP6 `[::1]:7898` | BLOCK | Live IPv6 TCP listener |
| UDP6 `[::1]:7898` | BLOCK | Live IPv6 UDP listener |
| TCP4 `127.0.0.2:7898` | BLOCK under address rule | Requires new target Probe and separate explicit permission to extend beyond exact `127.0.0.1`/`::1` L1 scope |

| Independent non-target synthetic Probe, while filters active | Expected |
|---|---|
| All same endpoints for which the listener is live | ALLOW, because its AppID differs |

After the dynamic session closes: both target and non-target must return to their measured baseline on the same live endpoints; listener must then stop; no test ports remain bound; Guest stays zero-NIC; original VM and checkpoint remain unchanged. An independently correlated WFP event is required if the project continues to claim direct WFP block attribution.

## 4. A.7.32 gate status — intentionally unchanged

The current manifest is still blob `177720f9a90addf2fb973d5d5367cced16152df7` with `authorization.state=NOT_GRANTED`, `explicit_case_by_case_permission=false`, `automatic_execution_allowed=false`. The current pure-stdlib gate is blob `da8e7887c4ee7e1a99ec1a42e79fd169be49f4c3`; even a complete fact pack only yields `MANUAL_REVIEW_REQUIRED` and never authorizes execution.

On the manifest as currently stored, the gate still reports 18 missing facts: 12 pre-write facts and 6 genuinely post-write facts. Some pre-write evidence now exists in A.7.50H/L/M records, but the manifest has intentionally not been modified. A clean design should split the present all-in-one evidence checklist into: **(P0) pre-write facts and exact scope approval**, then **(P1) post-write filter IDs/event correlation/recovery proof**. Do not fabricate future facts to satisfy P0.

## 5. Remaining safe work and the next human decision

O321 and O322 actual results are already recorded; do not rerun them. The actual HOST/Guest [P0G1 read-only preflight](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md) has passed; all six proposed GUIDs were absent from the two pinned historical snapshots and isolation guards passed. A separately named corrected-candidate source draft is now recorded in [the candidate review](A750P0-CORRECTED-CANDIDATE-SOURCE-REVIEW-2026-10-29.md). Only the default read-only configuration has been compile-checked; writer mode remains compile-blocked because the three-phase matrix, failure-path cleanup state machine and independent hard-deadline supervisor are incomplete. The separately guarded HOST/Guest launcher for the compiled, import-audited P0G2 observer is now authored, syntax-parsed by Windows CI, source-pinned, and covered by static contracts. It verifies the exact artifact manifest, Guest executable hash, bounded observer process, process termination, final Guest state and final HOST isolation. Latest CI run [40876494994](https://github.com/KleeCat/claude-network-guard/actions/runs/40876494994) passed 176 static/approval/repository tests and Windows compile/link/manifest/import checks. The operator has completed the pinned read-only P0G2 launcher; its result and final guards are recorded. The separate P0G3 Security-log WFP audit availability observer and HOST launcher are source-pinned, statically tested (189 tests) and PowerShell-parser validated by Windows CI. The next human action is one guarded P0G3 read-only run. It will not enable audit policy, change Security-log settings, change WFP or generate traffic. Writer gaps remain repository-only work and no WFP write is authorized. Do not compile the writer branch, invoke `--lab-apply`, add/remove any WFP object, change global WFP diagnostics, alter the VM/network, or touch the original lab.

**A future active-filter experiment is a new explicit authorization boundary.** It must name the exact writer source/hash, exact target path/hash/AppID, fixed object schema, target and non-target cases, any expanded loopback address, event evidence policy, state-hash/recovery method, 60-second maximum dynamic session, and abort/cleanup rules. Silence or prior approval for A.7.50L is not approval for WFP writes.

**Current status:** `A750L_L1_TARGET_AND_NONTARGET_BASELINES_PASS=True`; `A750M_TARGET_NON_TARGET_APPID_DISTINCT=True`; `A750N_STATIC_REVIEW_COMPLETE=True`; `P0G2_ACTUAL_RUN_COMPLETED=True`; `P0G2_RESULT=NO_USABLE_EXISTING_EVENTS`; `P0G2_EVENTS_ENUMERATED=0`; `WFP_WRITER_CANDIDATE_NOT_READY=True`; `WFP_MUTATION_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
