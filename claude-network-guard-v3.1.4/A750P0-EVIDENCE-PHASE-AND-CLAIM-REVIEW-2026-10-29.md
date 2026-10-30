# A.7.32 P0 — Evidence phases, event observation, and claim review

**2026-10-29 JST. Repository-only proposal. NOT APPROVED; NOT RUN.**


## 2026-10-30 actual P0G2/P0G3 passive evidence — current gate

This is a **subsequent measurement** and supersedes the earlier statement below that WFP net-event or Security-audit availability was unknown. The offline disposable Guest's actual P0G2 observed zero existing WFP net events within its bounded read-only sample despite collection being enabled. On 2026-10-30 09:07:50 UTC the guarded P0G3 query completed successfully: Filtering Platform Connection audit=`NONE`, Packet Drop audit=`NONE`; the Security log remained enabled (`3206` total records), while a 30-minute query of 5152/5153/5156/5157 returned zero events. This is a successful *availability* measurement, **not event attribution** and not proof that WFP had no activity.

The previously proposed independent event-evidence claim therefore remains **UNSATISFIED**. Source-only work on case design may continue; no audit enablement, WFP option changes, writer build/execution, or active traffic are authorized. A separately scoped approval/evidence-rule decision would be required for changing the observation environment or the claim. [Real evidence](A750P0G3-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md) · [Decision gate](A750P0G3-EVIDENCE-DECISION-GATE-2026-10-30.md). A732 authorization remains `NOT_GRANTED`, production **NO-GO**.


This review makes the next experiment concrete without changing the existing authorization record, gate, or tested executables. It does not authorize a writer-enabled compilation, `--lab-apply`, WFP object or option changes, VM changes, or a new network test. The original manifest remains `NOT_GRANTED`; production remains **NO-GO**. Proposed observations and future results below are not reported as measurements.

## 1. Review conclusions and corrections

The existing work can proceed with source preparation, a precise case plan, and read-only capability checks before requesting an active-filter experiment. The following corrections apply to the interpretation of the earlier [P0 packet](A750P0-PREWRITE-REVIEW-PACKET-2026-10-29.md) and [case draft](A750P0-CASE-SCOPE-AND-OBJECT-SCHEMA-DRAFT-2026-10-29.md).

1. **No option writes does not imply no independent event evidence.** Existing WFP events may be readable without changing collection settings. Their availability on this Guest has not been established. First inspect the current setting and supported read access; do not immediately remove the event-attribution requirement or request a diagnostic-setting change.
2. **The FIX11 address comparison is `!= 127.0.0.1`.** Its `kLoopbackV4` constant is `0x7F000001`; `NotV4ProxyAddress()` uses `FWP_MATCH_NOT_EQUAL`. `127.0.0.2` is an example of a possible additional test endpoint, not the comparison constant in FIX11. It remains outside the five-case proposal below.
3. **A stable filter GUID does not preassign its numeric runtime ID.** Planned `filterKey` values belong in P0. BFE-returned numeric `filterId` values belong in P1, even when the GUIDs were assigned in advance. Conversely, the IDs of the two existing WFP layers can be read before a write; they need not be invented or deferred until P1. [MS3](#ms3) [MS4](#ms4) [MS5](#ms5)
4. **O322 proves historical object-content consistency with a defined fingerprint.** It neither observes the live policy immediately before a future experiment nor proves a future recovery. Its raw `netsh` option-output hash does not reveal whether collection is currently enabled.
5. **Source preparation is separate from execution permission.** Preserve FIX11 as an immutable historical candidate. A separately named source candidate and reviewable harness can be authored and statically reviewed without changing the authorization manifest. Such work must not be described as approved, compiled with writer support, or executed.

## 2. Unchanged authorization artifacts

The manifest and gate bytes below were read during this review and remain unchanged. The historical test pin was separately corrected as described below; this document makes no code change.

| Artifact | Observed identity | Review meaning |
|---|---|---|
| `a732_wfp_guest_approval_manifest.json` | Git blob `177720f9a90addf2fb973d5d5367cced16152df7`; SHA-256 `2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34`; 2,877 bytes | Original authorization remains `NOT_GRANTED`; explicit permission and automatic execution remain false |
| `a732_wfp_guest_approval_gate.py` | SHA-256 `DD99593FD8953C30962A20D44015D28CFAADD7B6A7BD5E8742F124577327DF04` | Read-only completeness checker; even complete facts yield only `MANUAL_REVIEW_REQUIRED` |
| `test_a732_wfp_guest_approval_gate.py` | Current manifest pin `2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34` | Test-only provenance/pin correction completed separately; original manifest and gate unchanged |

Evaluating the current manifest using the unchanged gate returns `BLOCKED_PENDING_PREFLIGHT` with 18 missing fields. This is an evidence-completeness result, not an instruction to populate unknown facts or bypass the gate.

The review found one stale test pin: it expected manifest SHA-256 `D9752A8B5027A3896810029516E289CD2F3FE7CF92CCCFD5D86790A6AF6B8924`, different from the verified current manifest above. The continuation corrected only that test reference and added a provenance comment, preserving the actual manifest and gate bytes. Verification of the corrected tree reported all **146 A732/A73 tests passing**. This resolves the stale test reference; it grants no execution permission and does not supply any missing runtime evidence.

## 3. Exact environment and executable identities

The environment remains the separately created offline Guest, `CNG-A7-Disposable-Offline-20261028`, VM ID `4fd64c9b-5e10-401a-a834-d3996200e315`. Existing evidence records Windows 11 Pro `26300.9457`, Guest physical NICs 0, Hyper-V adapters 0, DVD ejected, and the independent local console/PowerShell Direct recovery path.

The immutable clean checkpoint is `b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f`. The original `CNG-WFP-Lab` stays Off with checkpoint `ab477f2d-9128-49e1-925b-4986a78e5d5b`. The successful A746 marker restore drill proves that the earlier clean checkpoint was recoverable; it does not prove that it contains the subsequently installed compiler, SDK, probes, or O2 evidence. A checkpoint restore is not a routine preparation step and must not erase those later artifacts without a specific recovery decision.

| Identity | Target | Independent non-target |
|---|---|---|
| Proposed evidence alias | `CNG-TEST-TARGET-A750F` | `CNG-TEST-NONTARGET-A750L` |
| Guest path | `%LOCALAPPDATA%\CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe` | `%LOCALAPPDATA%\CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe` |
| Actual EXE SHA-256 | `9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF` | `E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE` |
| Actual AppID SHA-256 | `B16C81C7B49386963A655DEA4A6929C88F95833141D0793A7672E0C10983C802` | `8583AF65FC9A0EC6C806A5DC698529B9A1D5DF0D92B2F9DEDF635EC23E5679A2` |
| Actual AppID length | 184 bytes | 196 bytes |

These aliases are proposed labels for the review, not substitutions for real AppID validation. The current gate accepts `CNG-TEST-` labels; it does not itself prove that a label corresponds to the intended executable. A future plan must bind each label to its resolved absolute Guest path, exact file digest, AppID length and digest, and the evidence that supplied them. Keep raw AppID/path-containing event data Guest-local.

FIX11 source remains `wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp`, blob `d555ac96a2cd4238267ff9ebbc0f75210f44a167`, SHA-256 `FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596`. Its old `%TEMP%\CNG-Lab` path and old Probe digest are not accepted for this case. A replacement source digest is **not yet a supplied fact**.

## 4. Proposed six-object schema

Retain the six previously proposed GUIDs. They identify proposed new objects, not existing objects or authorization.

| Object | Planned stable GUID | Proposed exact role |
|---|---|---|
| Provider | `A7503220-7A32-4D00-8000-000000000001` | One nonpersistent lab provider; no service installation, provider context, or callout |
| Sublayer | `A7503220-7A32-4D00-8000-000000000002` | One lab sublayer linked to the provider; weight `0x100` |
| F1: address | `A7503220-7A32-4D00-8000-000000000011` | `ALE_AUTH_CONNECT_V4`; target AppID equal AND remote IPv4 address not equal to `127.0.0.1`; `FWP_ACTION_BLOCK` |
| F2: port | `A7503220-7A32-4D00-8000-000000000012` | `ALE_AUTH_CONNECT_V4`; target AppID equal AND remote port not equal to `7898`; `FWP_ACTION_BLOCK` |
| F3: protocol | `A7503220-7A32-4D00-8000-000000000013` | `ALE_AUTH_CONNECT_V4`; target AppID equal AND IP protocol not equal to TCP (`6`); `FWP_ACTION_BLOCK` |
| F4: IPv6 | `A7503220-7A32-4D00-8000-000000000014` | `ALE_AUTH_CONNECT_V6`; target AppID equal; `FWP_ACTION_BLOCK` |

For all four filters, explicitly set `filterKey`, `providerKey`, `subLayerKey`, layer, action, conditions, and zero flags. Preserve `FWP_EMPTY` requested filter weight and record the BFE-selected effective weight after insertion; a low sublayer weight is not evidence of runtime behavior. No persistent or boot-time flags, `CLEAR_ACTION_RIGHT`, callouts, provider contexts, broad application wildcard, or unrelated-object removal is proposed. Microsoft distinguishes the input key/conditions from the returned `filterId`/effective weight. [MS3](#ms3)

The eventual approved writer would create provider, sublayer, then four dependent filters in one explicit transaction inside one dynamic session. A failed add must abort the whole transaction, not commit the preceding subset. Dynamic-session termination provides automatic object deletion, but observed absence and recovery tests must still confirm the result. [MS6](#ms6)

Collision evidence has two separate meanings:

- P0G1 searches the two pinned historical XML files. A zero count means only that the proposed GUID strings were absent from those files. The existing prepared script remains **NOT RUN** unless a new real operator result is supplied.
- Immediately before any future approved add, the writer must query each intended object type by its exact key in current WFP state, accept only the documented not-found result, and abort on an existing object or any access/error ambiguity. A race or duplicate-key error during the transaction also aborts. Do not delete, overwrite, reuse, or rename another object's key to get past this check.

Numeric filter IDs are recorded only from successful adds and independently verified readback after commit. Stable GUIDs are not numeric IDs. The two built-in layer objects can instead be queried with `FwpmLayerGetByKey0` in a read-only P0 observation and their returned `UINT16 layerId` values recorded for later event matching. [MS4](#ms4) [MS5](#ms5)

## 5. Five-case matrix and its claims

No new endpoint is added. Listeners must remain alive for the entire baseline, active, and recovery matrix; neither synthetic Probe acts as its own positive control.

| Case | Endpoint | Existing no-rule target/non-target baseline | Proposed target while active | Proposed non-target while active | Expected filter for a target drop |
|---|---|---|---|---|---|
| C1 | TCP `127.0.0.1:7898` | Both PASS | Success | Success | None of F1–F4 |
| C2 | TCP `127.0.0.1:7899` | Both PASS | Blocked | Success | F2 |
| C3 | UDP `127.0.0.1:7898` | Both PASS | Blocked | Success | F3 |
| C4 | TCP `[::1]:7898` | Both PASS | Blocked | Success | F4 |
| C5 | UDP `[::1]:7898` | Both PASS | Blocked | Success | F4 |

The existing PASS entries are the earlier H/L evidence; all active/recovery outcomes remain **NOT RUN**. A future run must establish contemporaneous listener readiness and baseline success before adding filters. After session closure, both programs must return to baseline for all five cases; then stop listeners and verify all test ports are released.

C2–C5 need both observed application behavior and independently read, matching WFP drop evidence for an attribution claim. Probe exit `1`, timeout, failed connect, or no UDP response alone is not sufficient. Distinguish a harness timeout from an expected application failure. C1 and the non-target controls require actual application success; the absence of a drop event is not a positive success test.

**F1 has readback coverage but no behavior/attribution coverage in this matrix.** No claim that every created rule has been exercised is permitted. `127.0.0.2`, other loopback addresses, real Claude/Clash/WSL/ChatGPT, external addresses, DNS, and external egress remain outside the proposed run. If address-rule behavior is later necessary, prepare a separate reviewed Probe and exact additional case rather than silently extending this one.

## 6. Preferred event method: read existing WFP events without changing settings

### 6.1 Why the existing wording is too strong

Microsoft documents collection value `1` as the default and provides `FwpmEngineGetOption0` to read its current value. Defaults do not establish the state of this Guest. The O322 `netevents` fingerprint establishes identical observed text, not the decoded Boolean or event-read capability. Therefore the current evidence is **UNKNOWN**, not “disabled” and not “independent attribution impossible.” [MS1](#ms1) [MS2](#ms2)

Prefer the existing WFP event-management API over a new packet capture or security-audit configuration. A proposed reader needs no `FwpmEngineSetOption0`, `netsh wfp set`, capture start/stop, audit-policy change, log clearing, or global logging toggle. If collection is disabled, preserve that setting and report the limitation. The documentation's suggestion to enable events after `FWP_E_NET_EVENTS_DISABLED` is not permission to do so here. [MS7](#ms7)

### 6.2 Read-only capability facts still missing

A separate, reviewed, read-only observation should return only these bounded facts:

- Current `FWPM_ENGINE_COLLECT_NET_EVENTS` typed value (`FWP_UINT32`, `0` or `1`), API status, and whether the same value persists after the observation.
- Ability to create and destroy a narrowly restricted event enumerator with the operator's current permissions; the API requires enumeration access. Do not alter permissions on failure. [MS8](#ms8)
- Exact supported event API/structure version and the two real layer IDs returned for the expected layer keys.
- A recent Guest UTC timestamp, timezone identifier/offset, and host/Guest clock comparison; use monotonic time for deadlines independently of wall-clock timestamps.
- Identity rechecks for both synthetic executables and AppIDs, plus the existing Host/Guest isolation guards.

A zero-event result before active filters is normal and does not test whether future drops will be logged. No synthetic traffic or writer is required merely to read the option and API availability. P0G1 as currently written does **not** provide these event capability facts; a successful P0G1 result must not be described as doing so.

### 6.3 Correlation during a separately approved run

Use an independently implemented reader with its own WFP engine handle and no writer APIs. The reader verifies BFE event content rather than treating the writer's own `matched=true` output as external evidence.

For each negative case, record the Guest UTC start/end and a unique case ordinal. After that case ends, create a **new** `FWPM_NET_EVENT_ENUM_TEMPLATE0` restricted to that time interval, exact target AppID, classify-drop type, and that case's protocol and loopback endpoint. These supported conditions are ANDed. Do not pass a null template or broadly export unrelated events. [MS9](#ms9)

An enumeration handle reflects the log when it was created; keeping a pre-case handle and polling it will not retrieve subsequent events. Read bounded pages, free each returned array, and destroy every handle. If a short bounded recheck is needed for event-delivery latency, create another handle with the same fixed interval rather than widening scope or rerunning the probe. WFP logs are bounded and overwrite older entries, so promptly reading each case reduces evidence-loss risk without proving loss impossible. [MS7](#ms7) [MS10](#ms10)

Accept a case-attribution record only when all of the following agree:

1. `FWPM_NET_EVENT_TYPE_CLASSIFY_DROP`, event timestamp within the recorded case window, and all required header presence flags.
2. Event AppID length/digest equal the measured target identity; exact IP version, protocol, remote loopback address and port match the case. Missing fields are not guessed. The header exposes a timestamp and AppID; it does not supply a general process-ID field for this design. [MS11](#ms11)
3. Drop `filterId` equals the independently read numeric ID of F2, F3, or F4 expected for that case, and `layerId` equals its expected layer readback. Direction and loopback fields, when present in the selected structure, must be consistent with this outgoing loopback test. [MS12](#ms12)
4. The independently checked active filter still has the planned GUID, provider/sublayer, exact AppID, action, conditions and flags. The listener and non-target controls have not failed.

Only export the case alias, allowed synthetic tuple, UTC window, expected lab GUID/returned lab ID, event type, AppID digest/length, validation flags, and counts after the existing redaction review. Never export unrelated raw event objects, user SIDs, raw AppID blobs, enterprise/package identities, or other application paths. An additional event outside the expected attribution is diagnostic evidence, not a reason to relabel it as the lab filter.

### 6.4 Explicit outcomes

| Observation | Outcome and next action |
|---|---|
| Collection `1`, read APIs work | Capability observed; actual C2–C5 attribution still requires the future approved run |
| Collection `0` / `FWP_E_NET_EVENTS_DISABLED` | `EVENT_OBSERVATION_UNAVAILABLE`; preserve settings; do not start an attribution-required writer run |
| Access denied / unsupported API / malformed result | `EVENT_OBSERVATION_UNAVAILABLE`; no ACL, service, or option repair automatically |
| Active target behavior fails but no matching event | `ATTRIBUTION_INCONCLUSIVE`; close dynamic session and complete cleanup; no attribution PASS |
| Correct event but behavior/control/readback differs | Overall case FAIL or INCONCLUSIVE; no selective PASS |
| Correct behavior, strict readback, controls and correlated event | Case-level evidence eligible for P1 review; not production authorization |

If existing read-only collection cannot supply adequate evidence, the smallest later decision is whether to approve a precisely described diagnostic-setting change, or a separately labelled behavior-only experiment that makes no attribution claim. Neither fallback is selected or authorized now. Do not ask the user to abandon attribution before the read-only option has been evaluated.

## 7. O322 fingerprint semantics and a future recovery comparison

The recorded aggregate is `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`. Its actual inputs are detailed in the [O322 result](A750O322-CANONICAL-POLICY-STATE-DIGEST-RESULT-2026-10-29.md): the two historical O2 XML snapshots and the current read-only netevents-output fingerprint, which was checked against O2.

The continuation independently recomputed this aggregate from the six reported section hashes/counts and the netevents fingerprint using the implementation's fixed row order and LF joins, obtaining the same digest. `SnapshotBytesEqual=True` in the historical output means **equal file lengths**, not equal byte contents: the two recorded raw SHA-256 values are different. Only the defined canonical object-content comparison establishes the reported equality.

The [pinned O322 implementation](wfp_lab/A750O322-HOST-CANONICAL-POLICY-STATE-DIGEST.ps1) uses a custom token algorithm: lowercased XML local names, depth and start/end tokens, hashed attribute/text values, per-item token hashes, sorted per-section item hashes preserving multiplicity, fixed section order/counts, then the netevents text fingerprint. It ignores comments and insignificant whitespace. It uses the runtime's line endings in item token construction and does not implement a general W3C XML canonicalization standard. Pin its exact algorithm/runtime convention when comparing results.

Both reported historical aggregate digests include the **same current option hash**, read once during O322. This is a useful explicit composite, not two independent contemporaneous option captures. The six sections are filters, providers, providercontexts, layers, callouts and sublayers; dynamic sessions, capture timestamps, event-log contents and every other WFP runtime component are not covered. Count equality alone would be insufficient; the verified item-multiset equality is the stronger evidence.

Proposed sidecar field names are `baseline_policy_object_digest`, `recovery_policy_object_digest`, `digest_algorithm_id`, `digest_implementation_sha256`, `covered_collections`, `option_observation`, and `capture_utc`. Keep the existing manifest's broader `baseline_guest_wfp_state_hash` and `recovery_guest_wfp_state_hash` untouched. Any future mapping into those fields requires an explicit reviewed semantic decision; this document does not redefine them.

A future experiment needs fresh read-only policy/option observations immediately before its first write and after session closure, using the same reviewed algorithm. The current O322 script intentionally accepts only the historical hashes and cannot be repurposed by silently removing those pins. Keep the historical result intact and prepare a separately named helper if new captures become part of the approved run. On mismatch, preserve evidence and diagnose; do not discard changed objects, ignore new fields, or alter expected counts merely to obtain equality. A matching narrow digest, all six lab keys absent, successful recovered behavior, and intact isolation are separate required recovery observations.

## 8. P0/P1 separation without editing the legacy gate

Use a separate review packet and proposed result schema; do not change the frozen gate or fill the manifest with placeholders. The 18 current completeness gaps split as follows.

| Phase | Current missing fields | Truthful handling |
|---|---|---|
| P0: scope and identities (5) | `exact_filter_schema_review`; `tested_stub_executable_sha256`; `reviewed_wfp_fixture_sha256`; `expected_test_appids`; `planned_exact_object_manifest` | Bind measured Probe identities and proposed object schema to a separately frozen candidate; fixture hash remains missing until source exists |
| P0: environment and baseline (5) | `guest_clock_and_timezone`; `baseline_case_evidence`; `non_target_stub_baseline_evidence`; `baseline_guest_wfp_state_hash`; `layer_id_expected` | Cite H/L and O322 with their limits; acquire fresh clock/layer observations and reviewed digest semantics before a future run |
| P0: planned object keys (2) | `named_test_provider_guid`; `named_test_sublayer_guid` | Proposed GUIDs are plan values; require historical/live collision checks at their respective times |
| P1: active evidence (3) | `active_filter_readback_evidence`; `independently_correlated_filter_event_evidence`; `filter_id_expected` | Real committed readback, correlated events, and numeric IDs only; preset keys do not supply them |
| P1: recovery evidence (3) | `recovered_case_evidence`; `non_target_stub_recovered_evidence`; `recovery_guest_wfp_state_hash` | Actual post-close target/non-target tests and reviewed recovery digest only |

P0 completeness can establish that a concrete case is ready for a human execution decision. It cannot produce P1 facts. P1 completeness assesses the observed run; it cannot retroactively authorize it. The legacy gate remains a conservative all-facts checker with no executor; synthetic unit-test fixtures must never be copied into evidence.

The proposed claim levels remain separate: historical no-rule baseline; exact active-object readback; target/non-target behavior under active objects; independently correlated drops for C2–C5; and post-close recovery. A run may satisfy an earlier level while failing a later one. Production Claude proxy enforcement remains untested by this five-case lab design.

## 9. Time limit and cleanup are implementation obligations

The planned maximum active interval is 60 seconds. Ten active invocations (five target plus five non-target), each allowed eight seconds, have an 80-second worst-case budget before overhead. The plan must therefore enforce one shared remaining budget and report an incomplete matrix on exhaustion; it cannot promise completion or quietly extend the active interval.

The old FIX11 loop starts its timer after commit and readback. Its comments also acknowledge a post-I/O timeout check rather than an absolute bound on synchronous I/O. A new candidate must not inherit those limitations while claiming a hard 60-second maximum. Start the active budget conservatively before commit, use monotonic elapsed time, reserve cleanup time, avoid unbounded blocking in the controller, and design an independent watchdog that holds only the exact created process/job handles. No broad process-name killing is allowed. The watchdog and actual observed object lifetime remain unimplemented/unverified requirements, not guarantees made by this review.

On mismatch, evidence failure, timeout, or isolation failure: stop starting probes, terminate only owned child processes if needed, abort any open transaction, close the dynamic session, independently verify exact lab keys are absent, collect bounded recovery evidence, and clean owned listeners/ports. Record any cleanup failure explicitly. Do not delete unknown WFP objects or automatically restore the old checkpoint and lose later evidence. If the approved cleanup cannot establish recovery, the independent Host console and separately rehearsed checkpoint path provide the escalation route; that intervention is a real user boundary.

## 10. Concrete remaining work and smallest user boundary

Repository work can finish before asking for a new active-test decision:

1. Preserve the original manifest/gate bytes and FIX11; prepare a separately named candidate that binds the identities and six-object schema above. Record its source hash and static review, including timing/cleanup limitations. No writer build or run follows automatically.
2. Keep P0G1 narrowly described as historical GUID/identity/clock preflight. If event capability is needed next, prepare a separately pinned read-only helper limited to typed option reads, layer readback, and bounded event-enumerator capability; include import/API checks showing no writer or option-set calls.
3. Freeze a sidecar plan with exact source identities, the five cases, event-correlation predicates, digest semantics, deadline and cleanup conditions. Define result fields with `NOT_RUN`/unknown states; do not prepopulate observed IDs or PASS results.
4. Reconcile the two earlier document errors (address comparison and assumed event conflict) through separately reviewable repository changes. The stale test reference has already been corrected and verified as described above. These maintenance changes do not alter the user's authorization state.

The next Host-side read-only helper requires the user to run the exact pinned command because no direct Windows Host control is established. Its result must not be inferred from source inspection. Once all available P0 facts and source review are complete, request one concrete, case-specific approval for the frozen writer build/run, six objects, five-case target/non-target matrix, existing-event read method, narrow digest comparison, 60-second budget, and cleanup. State any still-missing fact before that request. Do not request expanded addresses or diagnostic-setting changes speculatively; those become separate decisions only if the chosen narrow method cannot meet the stated claim.

**Current review status:** `REPOSITORY_DESIGN_REVIEW_ONLY=True`; `ORIGINAL_AUTHORIZATION_UNCHANGED=True`; `P0G1_ACTUAL_RESULT_NOT_SUPPLIED=True`; `CURRENT_NETEVENTS_SEMANTICS_UNKNOWN=True`; `READONLY_EVENT_METHOD_PROPOSED_NOT_RUN=True`; `ACTIVE_AND_RECOVERY_EVIDENCE_NOT_RUN=True`; `WRITER_EXECUTION_NOT_AUTHORIZED=True`; `PRODUCTION_NO_GO=True`.

## Microsoft primary references

These references establish API semantics. They do not establish the current Guest configuration, prove compatibility of a future implementation, or grant execution permission.

<a id="ms1"></a>**MS1.** [FwpmEngineSetOption0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginesetoption0): collection values/default and global-setting behavior; cited only as documentation, not a proposed call.

<a id="ms2"></a>**MS2.** [FwpmEngineGetOption0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginegetoption0): typed current option readback.

<a id="ms3"></a>**MS3.** [FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0): input keys, flags, condition semantics, weight and returned numeric identifier.

<a id="ms4"></a>**MS4.** [FwpmFilterAdd0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0): numeric runtime identifier returned by an add.

<a id="ms5"></a>**MS5.** [FwpmLayerGetByKey0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmlayergetbykey0) and [FWPM_LAYER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_layer0): read-only lookup and layer ID.

<a id="ms6"></a>**MS6.** [WFP Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management): dynamic sessions, transactions and automatic object deletion.

<a id="ms7"></a>**MS7.** [FwpmNetEventEnum4](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventenum4): disabled-event status, enumeration snapshot, paging and returned-memory cleanup.

<a id="ms8"></a>**MS8.** [FwpmNetEventCreateEnumHandle0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmneteventcreateenumhandle0): restricted enumeration, access rights, handle cleanup and transaction constraint.

<a id="ms9"></a>**MS9.** [FWPM_NET_EVENT_ENUM_TEMPLATE0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_enum_template0): time interval and supported AppID/tuple/type conditions.

<a id="ms10"></a>**MS10.** [WFP Logging](https://learn.microsoft.com/en-us/windows/win32/fwp/logging): existing event log, bounded retention and enumeration snapshots.

<a id="ms11"></a>**MS11.** [FWPM_NET_EVENT_HEADER3](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header3): timestamps, AppID, network fields and presence flags.

<a id="ms12"></a>**MS12.** [FWPM_NET_EVENT_CLASSIFY_DROP2](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2): filter/layer IDs, direction and loopback information.
