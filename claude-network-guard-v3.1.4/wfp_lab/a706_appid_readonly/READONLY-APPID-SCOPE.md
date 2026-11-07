# A7-06 read-only AppID preparation

This package prepares the portion of A7-06 that can run without a privileged
WFP experiment or Windows VM. The implementation agent has written and checked
source only. **No Windows command, compiler, EXE or AppID API has been executed
by that agent.** The primary agent owns actual execution and independent replay.

`IdentityProbe.cs` uses exactly two WFP APIs: `FwpmGetAppIdFromFileName0` and
`FwpmFreeMemory0`. It never opens a WFP engine, creates a filter/session, changes
auditing or invokes network APIs. Its only other native API is the process
lifecycle read `IsProcessInJob`. `JobSupervisor.cs` uses only private Win32 Job
and process bookkeeping APIs, never a system-wide named Job.

The runner compiles two x64 managed GUI-subsystem probes with redirected standard
streams, distinct version markers
and namespaces. It preserves the exact generated C# source and PE artifacts.
All execution paths are exactly the fresh run's `runtime\A\probe.exe` and
`runtime\B\probe.exe`; no shell command or arbitrary child path is accepted.

Before any AppID query or descendant launch, each helper blocks on stdin for
`GO NONCE`. The outer supervisor creates its own unnamed KillOnClose Job,
starts the parent, assigns its exact process handle, confirms membership in that
exact Job, and only then sends GO. The helper's child inherits that Job and is
also held at a GO handshake until the parent confirms Job membership. The child
has fixed `--self` mode, so it cannot launch another generation.

The supervisor preserves the exact parent handle through bounded exit/stream
waits, closes the process reference, then independently reads Job accounting.
A single query must account for one Job process; a parent/child run must account
for two. Active count must be zero, Job handle close must succeed, and any forced
termination makes the case fail. Assignment failure never sends GO. Failure
cleanup terminates only the owned process/Job. This is process housekeeping,
not WFP enforcement or a general hostile-process sandbox.

The supervisor also reads the private Job's process-ID list before GO and retains
the exact initial member's image path, PID and creation time. Real Windows
diagnostics found that console-subsystem probes created an additional conhost.exe
after GO. Those samples remain rejected; GUI-subsystem probes avoid that process
while preserving redirected input/output and the strict one/two process counts.
The independent replay reads the archived PE subsystem rather than trusting the
compiler option alone. Windows PowerShell 5.1 uses CodeDom CompilerParameters for
the executable target, compiler options, output path and System.dll reference.

## Fixed native execution matrix

| Case | Executed image / mode | Measurement |
|---|---|---|
| R01 | A V1 `--self` | A reads its own exact native AppID bytes |
| R02 | B V1 `--self` | Same PE bytes at a different path |
| R03 | A V1 `--query B` | Cross-check B from another probe process |
| R04 | A V1 `--child B` | Actual A parent and B child each read their own AppID |
| update | Replace only B with V2 | Retain before/after bytes, hashes and version |
| R05 | B V2 `--self` | Same path after changed PE bytes |
| R06 | A V1 `--query B` | Cross-check updated B |
| R07 | A V1 `--child B` | Actual V1 parent / V2 child identities |

There are seven supervised executions, nine native AppID queries and two actual
parent/child relationships. The runner records observed comparison booleans; it
does not predeclare different-path or same-path-update equality as success.

## Output and independent checks

The run root is exactly
`C:\CDKTemp\CNG-A706-ReadOnly-<32-lowercase-hex-nonce>`. It must be fresh and
local, with no reparse point in its ancestors. Source SHA-256 values are required
arguments. The runner copies sources, compiles artifacts, runs the fixed matrix,
and finally removes only that run's `runtime` subtree after supervised process
cleanup. Static artifacts and raw logs remain for replay. These are the explicit
persistent output locations; CodeDom may use its default temporary compiler files
outside the nonce root. No claim of a complete filesystem-write sandbox is made.

- `events.jsonl`: scope and source pins, build-source pins, PE/file snapshots,
  execution command arguments and complete Job supervisor results, parsed native
  output and raw child output, update boundaries, result and cleanup.
- `R01.stdout.txt` through `R07.stdout.txt`, corresponding stderr files: raw
  top-level transcripts, separately hashed in execution events. Child stdout and
  stderr are losslessly embedded as Base64 in the parent transcript.
- `result.json`: completion, seven/nine counts, cleanup and measured comparisons.
- `artifacts`: original and exact per-version source, both compiled PE files.

AppID rows include schema/kind/nonce/version/PID, actual process image/hash,
queried path/file hash/size, API return status, blob length, exact blob hex,
SHA-256 and strict UTF-16 decoding. A read-sharing file handle remains open
during the query; before/after file bytes are checked. Child start/result records
bind parent PID, child PID, path, start time, exit code and exact raw output.

The primary agent should independently validate the fixed matrix, full native
bytes/length/hash/UTF-16, file-version transitions, parent/child PIDs, raw
transcript hashes, exact Job membership/counts/cleanup and source pins. The
runner's `Success`, counters or semantic booleans are not sufficient evidence.
Host network, DNS files and relevant surrounding state should be snapshotted by
the primary agent's external read-only wrapper, rather than added to this probe.

## Signature and enforcement limits

The generated EXEs are compiled without signing. The PE security directory is
read directly and recorded; an unexpected embedded certificate table rejects the
run. No system signed application is read or launched, no online signature or
revocation check is performed, and no Authenticode trust result is claimed.
An empty PE certificate directory alone does not establish catalog-signature
trust status. Signature trust, publisher-based policy and update acceptance
remain unverified.

This package can establish actual Windows AppID **metadata semantics** for the
fictional files if the primary agent runs it successfully. It cannot establish
whether installed WFP policy follows a file update, whether a child inherits a
parent's restrictions, whether AppID is a publisher/content trust boundary,
whether real Claude helpers are covered, or whether traffic was blocked. Those
require separate privileged, isolated network/filter evidence. Production
remains NO-GO.

## Execution interface for primary agent

Copy all three source files to a stable Windows directory, calculate their
SHA-256 values there, parse the PowerShell AST and compile/read-check C# before
running the native matrix. Then invoke Windows PowerShell x64:

```powershell
.\Run-ReadOnlyAppId.ps1 -Nonce NONCE32HEX `
  -ExpectedProbeSourceSha256 PROBE_SOURCE_SHA256_LOWERCASE `
  -ExpectedSupervisorSourceSha256 SUPERVISOR_SOURCE_SHA256_LOWERCASE `
  -ExpectedRunnerSha256 RUNNER_SHA256_LOWERCASE
```

No UAC, VM creation, real application stop or network action is required by the
source. A nested-Job restriction or API/compile failure must produce a rejected
sample; do not bypass the Job handshake to make the probe run.
