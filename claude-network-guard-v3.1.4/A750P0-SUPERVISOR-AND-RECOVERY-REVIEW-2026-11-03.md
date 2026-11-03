# A750 P0 supervisor and recovery review — 2026-11-03 JST

This change implements review models and disposable process tests. It does not
implement or authorize a WFP experiment, real audit-policy rollback, or production
protection. The A732 authorization remains `NOT_GRANTED`; the V1/V2 Writer compile
barriers and the 30-cell proposed Guest matrix remain unchanged.

## Defects corrected in the temporary-file watchdog

The old producer treated an existing `ready.json` as permission to write the fake
POST state. If it resumed after the watchdog's timer expired and restoration had
finished, it could write POST with no live watchdog left to restore it. In
addition, conflict and changed-baseline results returned exit code zero.

The [revised rehearsal](a750p0g4_synthetic_watchdog_rehearsal.py) makes the watchdog
the only normal-protocol writer of `current.json`. The producer submits one
token-bound fixed request, guarded by exclusive creation of a claim file, and
waits for acknowledgment. An expired or dead watchdog cannot apply a new request;
a stale readiness file no longer lets a producer change the synthetic state.
Conflict, tampered baseline and rejected requests return a nonzero exit code.
Request failures remain visible even when subsequent restoration succeeds.

On a producer startup/protocol exception, its child watchdog is allowed to finish
its bounded restoration and is then reaped. The intentional abrupt-exit case
still exercises a genuinely separate process that outlives its producer. The
[17 behavioral tests](test_a750p0g4_synthetic_watchdog_rehearsal.py) cover late,
duplicate and dead-watcher requests, ownership/baseline conflicts, acknowledgment
failure, and abnormal producer cleanup.

This is a cooperative protocol over marked temporary files. It is not a security
boundary against hostile same-user filesystem replacement, an audit-setting
mutator, or proof of a real 180-second rollback guarantee.

## Two-setting restoration retains compound failures

The [pure two-GUID model](a750p0g4_synthetic_audit_restoration_model.py) previously
selected a single failure point. That could not represent a primary apply/readback
failure followed by one or both restore failures. Independent cleanup failures
can now be injected together with a primary failure; all cleanup errors are
preserved in reverse restoration order without replacing the original error.
The original singular `cleanup_error` field retains the first cleanup error for
existing callers, while `cleanup_errors` contains the complete sequence.

The model also accepts a fabricated fresh pre-restore readback. It restores only
values changed by this trial that still match the trial's expected value. A
different external value is retained and reported as `SIM_RECOVERY_UNVERIFIED`;
failure or conflict on one GUID does not skip cleanup of the other owned value.
Already-restored values cause no new write. The [15 tests](test_a750p0g4_synthetic_audit_restoration_model.py)
include simultaneous primary/two-cleanup failure and changed-unowned-setting
cases. This comparison is a model, not an atomic compare-and-set API for Windows
audit policy; real concurrency and readback failure still require runtime design.

## Executable source-only supervisor transition model

[SyntheticSupervisor](a750p0_source_only_supervisor_model.py) now models event
ordering instead of evaluating isolated final outcomes only:

- Immutable Worker PID and creation identity, distinct supervisor identity,
  Job instance, run identity, and separate writer/read-only engine identities.
- The existing ordered baseline, active, and recovered matrices, each with ten
  target/non-target calls. The first failure latches and prevents new probes.
- A monotonic synthetic clock, an active timer armed before a modeled write,
  per-probe timeout checks, and a positive explicit cleanup reserve.
- Separate primary and cleanup errors; Worker exit and successful close are
  insufficient without independent exact-six-key absence evidence.
- Full, unique role/GUID matching and an independent read-only observer; missing,
  duplicate, wrong-scope, present and unreadable keys fail closed.
- Successful closure, stopped Worker/empty Job and six absent keys are all needed
  before the recovered phase. A failed close is never erased by absent keys.
  Duplicate cleanup reports cannot clear a failure or restart the matrix.

The [30 model tests](test_a750p0_source_only_supervisor_model.py) use fabricated
clock/evidence values. They do not authenticate IPC or acquire actual process or
BFE handles. Even a complete synthetic 30-cell trace reports attribution unproven
and all real-execution/production claims false.

The original budget conflict is deliberately retained: ten 8,000 ms probe maxima
total 80,000 ms before cleanup, exceeding the unchanged 60,000 ms active bound.
Admission can stop a run that lacks remaining time; it does not make the full
worst-case matrix fit or prove a hard OS scheduling bound. Source-only arithmetic
and transition checks must not be used to mark this runtime requirement complete.

## Native Windows process mechanism fixture

The standalone [C++ fixture](a750p0_supervisor_windows_fixture.cpp) creates only
its own fixed EXE roles: test parent, independent supervisor, Worker, descendant,
and unrelated sentinel. It accepts no external executable or PID target. The
supervisor owns the sole, noninheritable inner Job handle with kill-on-close set;
it creates the Worker suspended, assigns it before resuming, and passes only an
explicit event/mapping handle allowlist. The descendant inherits Job membership.

The parent independently opens read/synchronize-only observation handles after
matching PID, creation time, exact image and the outer containment Job. Both
children wait for this identity-pinning handshake before a failure is injected.
The parent leaves its outer rescue Job open throughout every success assertion,
so rescue cleanup cannot accidentally make the supervisor test pass. A separate
sentinel Job checks that unrelated test processes survive.

Four cases are required: normal completion; abrupt Worker exit leaving its child;
a hung Worker/descendant stopped by a monotonic timer; and the supervisor itself
being killed while it exclusively owns the inner Job handle. Every success needs
independent child-handle waits and zero active processes in the still-open outer
Job. The dead supervisor cannot emit a successful cleanup record. The fixture's
3-second synthetic activity budget is not the WFP experiment's 60-second bound.

The design follows Microsoft's documented [nested Job accounting and termination](https://learn.microsoft.com/en-us/windows/win32/procthread/nested-jobs),
[kill-on-close behavior](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects),
and [explicit inherited-handle lists](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
These API contracts support the fixture design; successful runtime evidence must
still come from the exact pinned source and compiled binary.

The source auditor pins SHA-256/length and rejects out-of-scope capabilities. A
dedicated Windows CI job builds with `/W4 /WX`, checks PE imports before execution,
and requires all four case markers plus false WFP/audit/production/timing claims.
The native executable is disposable and is not uploaded as a deployable product.

## Validation and next runtime boundary

CI [#75](https://github.com/KleeCat/claude-network-guard/actions/runs/41563418975)
on `2edbbad` passed 352 Ubuntu tests, the Windows Python/PowerShell checks and
read-only compiler checks. The native fixture also compiled with `/W4 /WX`, but
failed before the supervisor readiness handshake; no native lifecycle case was
counted as passed. Child diagnostics were unavailable because its inherited
handle list intentionally excluded the runner console. The follow-up records
per-role startup stages and the first error in the existing anonymous shared
mapping, and waits on readiness versus the supervisor process exit. It does not
enlarge handle inheritance or treat a startup timeout as success.

CI [#76](https://github.com/KleeCat/claude-network-guard/actions/runs/41563839324)
on `f006635` localized the failure to `exact_two_inner_processes`, after both
child roles reported ready and the descendant's inner Job membership matched.
CI [#77](https://github.com/KleeCat/claude-network-guard/actions/runs/41564612637)
on `244df6b` then recorded **four** inner Job members: the two fixture roles and
two `C:\Windows\System32\conhost.exe` processes. These failed runs remain evidence
of the startup defect, not successful lifecycle validation.

The fixed self-spawn now uses `DETACHED_PROCESS` in place of `CREATE_NO_WINDOW`.
All child IPC uses the explicit event/mapping handles, so no child console is
needed. Microsoft documents that [detached console processes have no attached console](https://learn.microsoft.com/en-us/windows/console/creation-of-a-console).
Job inheritance and the exact inner/rescue/sentinel counts **2/3/1** remain
unchanged; there is no breakaway flag or relaxed process-count test. Read-only
owned-Job diagnostics are retained and now also print on an unexpected
supervisor exit code, preserving errors during cleanup as well as startup.

CI [#78](https://github.com/KleeCat/claude-network-guard/actions/runs/41565003445)
on exact commit `7eb217727ccfd1e8f674ca866c6b86512e10d147` **passed all three jobs**:

| Validation | Observed result |
| --- | --- |
| Ubuntu relevant source/model/safety suite | 353 tests passed |
| Windows supervisor/watchdog/restoration Python subset | 62 tests passed (30 + 17 + 15) |
| Windows native source guard | 9 tests passed; source SHA-256 and length matched |
| Native MSVC build and PE import checks | `/W4 /WX /EHsc /std:c++17 /O2` build passed; forbidden imports absent |
| Native lifecycle execution | All four required case markers passed |
| P0G3 PowerShell behavior | Windows PowerShell 5.1 and PowerShell 7 synthetic checks passed |
| V1/V2 and observer read-only checks | Default object compilation, observer linking, import audit and manifest/source binding passed |
| Authorization and workflow guard | 18 preflight facts still missing; no automatic approval; manual-only workflows |

The native source is **25,726 bytes**, SHA-256
`C942B0CD6E5866B33273C64B5EB3FC5EE11CC8ED1A2051EAF281B211E3358FF9`.
The four runtime markers were `NORMAL_EXIT`,
`WORKER_ABRUPT_EXIT_DESCENDANT_REAPED`, `HUNG_TREE_DEADLINE_TERMINATION`, and
`SUPERVISOR_DEATH_KILL_ON_CLOSE`. The hung-tree sample recorded 3,016 ms for its
synthetic active-and-cleanup observation; this is a sample, not a hard deadline
guarantee. All four explicit WFP/audit/hard-deadline/production claims remained
`False`. The Windows Python/source checks overlap the Ubuntu suite and must not
be added to 353 as distinct tests.

The same 353-test suite also passed locally. The workflow remains
`workflow_dispatch`-only with read-only repository permissions. The successful
code is pinned above; subsequent status-documentation updates do not change the
validated source, tests or workflow.

The remaining production boundary includes the actual WFP Worker integration,
fresh six-key BFE queries after real session closure, real baseline/active/recovered
traffic, independent filter-event attribution, and any real audit-policy change.
Neither a Python model nor a successful disposable Job test supplies these facts.
No live HOST/Guest, network, firewall, Clash, audit policy or WFP settings are
changed by this review.
