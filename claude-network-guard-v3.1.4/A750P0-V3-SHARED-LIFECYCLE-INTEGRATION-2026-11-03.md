# A750 P0 V3 shared lifecycle integration — 2026-11-03 JST

V3 is a new source-only candidate. V1/V2 remain byte-identical. The unconditional
`CNG_A750P0_WRITER_NOT_READY` barrier remains: no Writer-enabled build or execution
is authorized, and no real HOST/Guest/WFP/audit/network action is performed.

## Shared implementation

The new candidate calls the same C++ components exercised by the offline and
WFP-free Windows tests:

- `a750p0_matrix.hpp`: exact ordered 30-call plan and strict target/non-target
  output parser. Unexpected output, inconsistent exit/WSA/transport data, and
  timeouts cannot become expected blocks. Access denied is consistent behavior,
  never independent filter attribution.
- `a750p0_experiment.hpp`: parent sequencing. Preflight and initial absence precede
  baseline; an attempted active phase always reaches a separate recovery
  observation even if its backend throws. Recovered probes require successful
  close, independent process/Job cleanup, six absent keys and a non-late sample.
  All primary, transaction, close and observation errors remain separate.
- `a750p0_supervised_worker_windows.hpp`: exact self-image spawning, explicit
  handle lists, suspended assignment to private Jobs, PID/creation-time matching,
  parent/supervisor observation handles and failure-priority waits. Only after
  the parent pins the worker does the supervisor grant callback execution.
  The supervisor is the sole owner of the inner kill-on-close Job. The parent
  keeps its rescue Job open until independent exit/empty checks finish.
- `a750p0_sixkey_recovery.hpp` and its Windows adapter: a fresh engine and read-only
  transaction query all six exact keys. Type-specific NOT_FOUND is required.
  Present objects, query failures, malformed status/pointer pairs, transaction
  failure and engine-close failure remain visible. No deletion or option-setting
  API exists in this adapter.

Shared payload is copied only after worker exit and Job emptiness are independently
observed. Worker and supervisor errors have distinct storage. Protocol settings
may reduce, but cannot increase, the compiled child budgets.

## V3 integration

The parent performs the interactive review acknowledgment once and retains both
probe file pins. Each phase worker repeats the noninteractive identity, hash,
path and isolation checks. The active worker opens the dynamic WFP session,
installs/readbacks the existing four scoped filters, executes the ten ordered
active calls, and records one explicit close attempt on success or failure.

Every probe uses the same strict parser and records its actual PID, creation time,
UTC interval, exit status and bounded output. Four unique nonzero filter IDs are
preserved. The parent independently revalidates the complete ordered trace.
A probe's private Job is observed empty before closure, and the outer supervisor
independently verifies the full worker tree at the end of the phase.

The active worker budget is 50 seconds with 10 seconds reserved for cleanup.
Per-probe admission uses the remaining budget capped at the existing 8 seconds;
startup, I/O and cleanup cannot produce a late success. The independent read-only
observer normally receives 5 seconds plus 1 second cleanup, reduced further by
remaining active time. If the active bound was already missed, a short recovery
observation is still attempted, but the missed deadline is retained.

These are admission and observation rules, not a hard OS scheduling guarantee.
Ten individual 8-second maxima still cannot all fit in 60 seconds. A slow run is
aborted; acceptance is not weakened to pretend the worst-case matrix fits.

## Evidence and remaining boundaries

[CI #79](https://github.com/KleeCat/claude-network-guard/actions/runs/41569566998)
on `fba6f35` passed all jobs. It validated the first shared supervisor version in
six real Windows process cases, the shared matrix/recovery fabricated-input C++
tests, and object-only Windows SDK compilation of the read-only recovery adapter.
It did not include the subsequent V3 integration or parent-death case.

The follow-up adds a parent-death case: an external fixture pins all four process
identities, terminates only its created synthetic parent, and verifies the entire
tree exits while its outer observation Job remains open. This demonstrates
parent-death containment; it does not claim the supervisor necessarily observes
the parent's death before kill-on-close takes effect. A reduced-budget case also
checks that the real child uses the smaller parent-supplied budget.

Current local checks pass the shared compiled C++ regressions and nine V3 source
contracts. Updated Windows runtime and V3 default-read-only compilation results
must come from the next exact-source CI run. The source digest manifest binds the
candidate and every shared C++ file; default compilation does not syntax-check
the blocked Writer branch.

Actual WFP matrix executions remain zero. Listener identity and independent WFP
event attribution are not supplied by probe output. Even a matching full behavior
trace returns an inconclusive status, with attribution, listener identity, hard
deadline proof and production authorization explicitly false. A732 remains
`NOT_GRANTED`, and production remains `NO_GO`.
