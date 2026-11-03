# A750 P0 — Independent supervisor design and O322 digest boundary

**2026-10-30 JST. SOURCE-ONLY REVIEW. NOT AN IMPLEMENTATION. NOT AUTHORIZED FOR GUEST EXECUTION.**

**2026-11-03 update:** the [supervisor/recovery follow-up](A750P0-SUPERVISOR-AND-RECOVERY-REVIEW-2026-11-03.md)
adds an executable pure transition model and corrects synthetic restoration
failures. The real WFP supervisor, hard deadline and post-write absence proof
remain unimplemented/unproved. The historical design below remains the runtime
acceptance boundary, not permission to run a Guest experiment.

This packet describes two distinct acceptance problems: (a) making an active dynamic-session test fail closed on a real wall clock, and (b) understanding what the historical O322 policy-object digest actually proves. Neither problem can be solved by treating a static test PASS as an active WFP experiment. The [26-case failure-injection contract](a750p0_source_only_failure_injection_contract.json) and [30-case proposed matrix](a750p0_source_only_30_case_plan.json) remain entirely `NOT_RUN` and unapproved.

## 1. O322: exactly what its 2026-10-29 actual result covers

Two pre-existing Guest-local `wfpstate` snapshots each had 1,782,883 bytes, but **different raw SHA-256 hashes**:
- Snapshot 1: `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2: `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.

O321/O322 proved equal **canonical item-content multisets and section SHA-256** over six object collections with exact snapshot counts: filters **498**, providers **13**, provider contexts **335**, layers **99**, callouts **90**, sublayers **22**. In O322 each canonical aggregate was constructed from ordered `section|count|SHA256` entries followed by a single contemporaneous read-only `netevents` options fingerprint `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`. Both aggregate SHA-256 values matched:
`5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`.

**Guaranteed meaning:** deterministic equality of the specified canonical collection multiset digests plus the single `netevents` option hash as serialized by the O322 script. **Not guaranteed:** identical raw WFP XML, identical runtime sessions/timestamps/process IDs, a complete BFE/WFP runtime state hash, proof of new post-mutation cleanup, proof that all six proposed lab keys are currently absent, any filter ID attribution, or historical equality of `netevents` at both original snapshot capture times. The O322 option was queried once later and placed into *both* canonical aggregate rows.

**Manifest consequence:** do not put this digest in `rollback.baseline_guest_wfp_state_hash` as if it covered the entire WFP state without a separately approved schema definition. It is an O322 historical *policy-object and option fingerprint*, not a fresh prewrite baseline. New tests must take and validate an immediate baseline for their exact authorized scope before any possible WFP mutation; no such baseline has been taken for an approved writer run.

## 2. Proposed independent supervisor/teardown boundary — no executable yet

A future **separately approved** supervisor must be independent of the writer thread's cooperative `kMaxActiveMs=60000` checks. Candidate source presently checks the 60-second elapsed budget before the next probe but may block in synchronous pipe, child/Job, BFE RPC or cleanup operations. It permits individual probe timeouts of 8,000 ms. Even ten sequential active target/non-target checks at their individual maximum would consume 80 seconds, before session startup/readback/cleanup; thus the full proposed 30-call matrix **cannot be represented as a proven hard 60-second active bound** by the existing source.

### Required ownership and evidence, prior to any active implementation

| Boundary | Concrete proposed rule | Unverified part |
|---|---|---|
| Start/identity | Freeze the exact SHA-256, AppID blobs, two EXE handles, unique writer PID/creation identity and Job, scoped Guest/HOST guards, owned six GUID keys; start an independent monotonic timer **before** any session/filter write | No supervisor process/Job binding implemented or run |
| Scope | The supervisor may signal/terminate **only** the exact approved writer and its scoped child Job; it may not kill unrelated processes, disable firewall rules or modify adapters | Kill/close behavior under Guest failure not measured |
| Failure trigger | Any first mismatch, child output/WSA failure, listener unhealthy, guard loss, duplicate filter ID or deadline limit **stops creation of new probes** | No unified cross-process abort state machine implemented |
| Session closure | Record the actual `FwpmEngineClose0` return/exception; if the worker is unresponsive, do not assume its process exit proves BFE cleanup | OS scheduling/RPC delays; exact close success unknown |
| Independent absence | Open a separate **read-only** BFE engine handle after closure and query the exact one provider, one sublayer and four filter keys; distinguish ABSENT, PRESENT and QUERY_FAILED | Six-key state not verified after any active experiment |
| Failure recovery | Preserve primary error and secondary cleanup failure separately. If any exact key is present or unreadable, report `RECOVERY_UNVERIFIED` and stop, not GO; preserve evidence. Never blanket-delete other filters | Failure-path recovery neither implemented nor tested |
| Recovered behavior | Only after six-key absence verified, check 10 recovered target/non-target loopback cases using the unchanged independent listener service | Proposed 10 cases not executed |
| Final status | Keep `hard_deadline=UNVERIFIED` unless an independently measured active-state lifetime and six-key absence meet the explicitly approved definition, including worst-case scheduling and failures | No wall-clock lifetime guarantee established |

### Required fault/timeout review cases

The static contract lists **26 unexecuted** scenarios spanning preflight, baseline, GUID collision, transaction error, post-commit readback mismatch, first active-case mismatch, listener disappearance, child/Job cleanup, isolation loss, cooperative/delegated timeout, close failure, missing six-key readback, residual objects, recovered mismatch and absent attribution evidence. No branch may conclude `ABSENCE_VERIFIED` solely from RAII destructor, dynamic-session intent, `TerminateProcess`, checkpoint restoration or `FwpmEngineClose0` attempt.

A true fixed deadline is a **claim with external dependencies**: timer and monitor scheduling, access to a scoped writer process/Job, BFE/RPC availability, and a separately observable object-absence query. If the requirement means “six WFP objects are independently verified absent no later than 60,000 ms after initial write,” source-level scheduling checks alone cannot establish it. If a weaker bound is proposed, a human scope/claim decision is required **before** changing test acceptance rules.

## 3. Independent event attribution is still unavailable

The actual P0G3 read-only query showed `Filtering Platform Connection=NONE` and `Filtering Platform Packet Drop=NONE`; the Security log itself was enabled with 3,206 total entries, but the completed last-1,800-second query found **zero** 5152/5153/5156/5157 events. Earlier P0G2's bounded WFP net-event read also returned zero relevant records. These observations do not rule out network enforcement elsewhere or establish attribution.

Do not authorize an audit-policy edit merely because this design packet exists. An exact, separately authorized audit change would require its own before/after audit settings, two specific GUIDs, rollback, log privacy, Guest guards and a clear evidence strategy. Enabling the audit categories, were it later authorized, would not retroactively generate historical events or grant permission to compile/run the WFP writer.

## 4. Current verified and unverified gates

| Gate | Status |
|---|---|
| P0G3 read-only audit capability measurement | **COMPLETE** |
| 30-cell baseline / active / recovered design | **DOCUMENTED, NOT RUN** |
| 26 fail-closed failure-injection spec | **STATIC CONTRACT, NOT RUN** |
| GitHub Actions [41034844291](https://github.com/KleeCat/claude-network-guard/actions/runs/41034844291) | **SUCCESS**: 216 Python tests; Windows default read-only checks |
| Active writer compile barrier | **PRESENT, UNCHANGED** (`#error CNG_A750P0_WRITER_NOT_READY`) |
| Independent supervisor and hard 60-second proof | **NOT IMPLEMENTED / NOT PROVED** |
| Post-write six-key absence proof and recovered matrix | **NOT RUN / NOT PROVED** |
| O322 digest substitution into full WFP rollback hash | **NOT APPROVED** |
| A732 case-specific authorization | **NOT_GRANTED** |
| Production | **NO-GO** |

**Decision boundary:** the team can continue repository-only reviews and create additional *non-executing* contracts. No audit-policy write, WFP option change, writer-enabled compilation, active Guest traffic or deployment follows from this packet. For any active next step, seek exact, case-specific human authorization after the test and rollback scope is fully defined.

## Reported O322 aggregate serialization contract

[Reported O322 fixture](a750o322_reported_aggregate_fixture.json) and [pure Python verifier](test_a750o322_reported_aggregate_contract.py) deterministically reconstruct the documented six ordered `section|count|SHA256` records plus the later single `netevents|SHA256` fingerprint joined with LF and SHA-256-hashed. Negative perturbations show that field, count, ordering or option changes alter the digest. This verifies the **reported serialization only**: it does not re-read the Guest XML, certify historical equality of option settings at capture time, prove complete WFP runtime equality, or authorize filling the A732 full-state rollback hash.
