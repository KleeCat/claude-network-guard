# A750 P0 V3 shared lifecycle integration

最新实测：第三次单次授权操作确实启动 Writer，实际 15 条调用中 14 条符合预期，第 15 条目标 UDP 返回 10060，触发失败停止。关闭后独立六键缺席；recovered/事件阶段未执行，监听端点全释放未通过。HOST 按授权应急关闭准确 VM，随后保持 Off、0 网卡。独立副本已恢复受界原文并删除，原磁盘链前后哈希一致。详见[第三次操作与日志留存修复](A750P0-V3-THIRD-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md)。新日志留存 scope 尚未在 Guest 执行；完整矩阵及生产防护未验收。下方阶段与哈希保留为历史记录。

**Latest actual operation, 2026-11-04 JST:** the user approved one offline Guest operation and conditional exact-VM emergency-off. The Guest job did not complete normally or return a result; the entry invoked emergency-off and confirmed the designated VM Off with zero adapters. Validated calls are 0/30, while actual calls, build outcome and candidate start are unknown. See the [first authorized operation result](A750P0-V3-FIRST-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md). There has been no automatic runtime retry or VM restart after that stop. The subsequent source-only diagnostic fix preserves job errors before removal; it does not grant or perform another experiment.

The following paragraphs preserve earlier preparation stages and their source identities.

**2026-11-04 JST: current runtime preparation is complete and gated; the actual WFP matrix remains 0/30.** The candidate now exports raw probe bytes and explicit observer/attempt status. CI #90 passed all five jobs on the updated source; CI #91 passed all five jobs, including the new dormant-driver and source-package checks on Windows PowerShell 5.1/7: 474 Python checks, 728 fabricated C++ cases and 13 WFP-free Windows process cases (overlapping test layers). See the [preparation validation record](A750P0-V3-RUNTIME-PREPARATION-RESULT-2026-11-04.md) for current hashes and the [single offline runtime request](A750P0-V3-SINGLE-OFFLINE-RUNTIME-REVIEW-REQUEST-2026-11-04.md) for the exact unapproved operation and contingency scope. A732 and all new runtime gates remain NOT_GRANTED; production remains NO_GO.

The paragraph below preserves the earlier CI #89 source identity and validation stage. It does not describe the newer raw-output candidate as byte-identical to `e445850`.

**2026-11-04 JST: CI #89 passed all five jobs, including the separately approved complete Writer compile/link/inspect/delete loop. No Writer was run or uploaded. Candidate C++ remains identical to `e445850`; A732 is NOT_GRANTED and production is NO_GO.**

The [authorized link result](A750P0-V3-AUTHORIZED-WRITER-LINK-RESULT-2026-11-04.md) records exact hashes, ordinal-import correction, 416 Python checks and successful cleanup. The [earlier object result](A750P0-V3-AUTHORIZED-WRITER-OBJECT-COMPILE-RESULT-2026-11-03.md) preserves CI #85. Older validation sections below represent their historical stage; full Writer linkage has now been checked, while its runtime remains untested.

## Shared implementation actually used by V3

- `a750p0_matrix.hpp` contains the exact ordered 30-call plan and strict
  target/non-target output parser. Unexpected output, inconsistent exit/WSA data
  and timeouts cannot become expected blocks. Access-denied output is behavior,
  never independent filter attribution.
- `a750p0_experiment.hpp` runs preflight, initial absence, baseline, active,
  independent final absence and recovered phases. Every attempted active call
  reaches final observation even if its backend throws. Recovered probes require
  successful close completion, independent process/Job cleanup, six absent keys
  and a non-late sample. Listener ownership gates precede all three phases.
- `a750p0_supervised_worker_windows.hpp` supplies exact-image child creation,
  explicit handle inheritance, creation-time Job assignment, PID/creation-time
  matching, parent/supervisor observation handles and failure-priority waits.
  The supervisor alone owns the inner kill-on-close Job. The parent keeps its
  rescue Job open until independent process-exit and Job-empty checks finish.
- `a750p0_sixkey_recovery.hpp` and its Windows adapter query all six exact keys
  through a fresh engine/read-only transaction. Only type-specific NOT_FOUND
  with no returned object counts as absent. Every API/cleanup error is retained.
- `a750p0_owned_listener_windows.hpp` owns one exact self-image listener across
  phases. It exclusively binds the fixed five loopback endpoints, uses IPv6-only
  sockets and the existing fixed UDP ping/ack protocol. Parent verification pins
  the process/Job and observes a cooperative heartbeat. Workers independently
  verify PID, creation time, image and endpoint ownership before installing
  filters and before/after each probe. No unrelated owner is terminated.
- `a750p0_event_attribution.hpp` and its Windows adapter read existing net events
  under unchanged collection options. A bounded fixed array preserves raw flags,
  time, AppID, protocol, endpoint, filter/layer IDs, direction and loopback status.
  Four blocked target cases require one exact metadata match each. Missing,
  duplicate, malformed, truncated or failed observations remain inconclusive.

The creation-time Job list closes the documented gap between creating a suspended
child and assigning it later. It does not inherit a Job handle or allow breakaway.
See [Microsoft's crash-window explanation](https://devblogs.microsoft.com/oldnewthing/20230209-00/?p=107812/)
and [JOB_LIST API semantics](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
The original four-case fixture remains historical mechanism evidence; V3 uses the
new shared implementation with creation-time assignment.

## Evidence preservation and cleanup

Shared payload is copied only after worker exit and Job emptiness are independently
observed. Stable but incomplete payloads retain filter IDs, partial probes, primary
labels and transaction/close errors. Raw worker/supervisor exits and control errors
are separate from API observations; failed delivery cannot make absent keys pass.

The active worker records one explicit engine-close attempt and a distinct
completion flag. If the worker dies inside the call, the attempt is not treated
as completed. Both initial and final six-key snapshots are printed, including
attempted flags, so an initial collision is not replaced by default final rows.

Listener cleanup observes the exact process and Job before closing the Job handle.
Its post-close endpoint query includes all TCP states, including closing/TIME_WAIT,
rather than only LISTENER rows. Remaining rows keep cleanup unverified. This is an
observation, not a future exclusive-bind guarantee; [Microsoft documents that
accepted connections can retain an exclusive endpoint after socket closure](https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse).

The independent event reader runs after pipeline recovery and listener cleanup, so
it cannot postpone the active-to-absence check. Its bounded raw records and target
AppID binding are printed with API and process-delivery evidence. It never changes
collection settings, audit policy, log retention or security options.

## Time and claim boundaries

The active worker budget is 50 seconds with 10 seconds reserved for cleanup.
Each probe is admitted with the remaining budget capped at 8 seconds. Startup,
I/O and cleanup cannot produce a late accepted case. The independent recovery
observer normally receives 5 seconds plus 1 second cleanup, reduced by the
remaining active bound; an already-late run retains its deadline failure.

Ten individual 8-second maxima cannot all fit within 60 seconds. Slow work is
aborted and missing cases stay incomplete. These checks and hosted-runner timings
are not an operating-system hard-deadline proof.

Net-event records do not include a process PID. Exact metadata matching therefore
remains separate from PID/creation-time attribution. The five-endpoint matrix also
does not exercise the IPv4 address-mismatch filter. No owned PERMIT event is
required for allowed cases because all four candidate filters are BLOCK filters.
A matching behavior trace still returns an inconclusive status, never production
approval. Actual WFP matrix executions remain **0 of 30 planned calls**.

## Exact validation record

[CI #83](https://github.com/KleeCat/claude-network-guard/actions/runs/41575004955)
on `e4458508a6b2e8ab9baf841f1a5c8f48a68615e2` passed all jobs:

| Check | Actual result | Limit |
|---|---|---|
| Ubuntu Python contracts | 353 existing + 21 shared/V3 = 374 passed | Includes drivers for the shared C++ tests; do not add them into one independent-case total |
| Shared C++ fabricated-input tests | Matrix 481; six-key 57; pipeline 68; event matching 117 | 723 logical cases, no WFP calls or network traffic |
| Original Windows native fixture | 4 real process cases passed | WFP/audit-free mechanism fixture |
| Shared Windows native fixture | 9 real process cases passed | Includes abrupt exit, deadline, supervisor death, parent death, reduced budget and suspended-child parent death |
| Windows repeated Python checks | 62 lifecycle/restoration; 9 original source guards; 5 shared source guards passed | These overlap existing tests |
| MSVC `/W4 /WX` | Native fixtures and pure cores compiled/ran; six-key/event/listener adapters compiled with `/c` | Adapters were not linked or executed |
| V1/V2/V3 default configurations | Object compilation passed | V3 Writer conditional branch remains excluded |
| Other existing checks | PS 5.1/7, read-only observer import/manifest checks and 48-workflow manual-only guard passed | No HOST/Guest action |

Failure history is preserved:

- [CI #79](https://github.com/KleeCat/claude-network-guard/actions/runs/41569566998)
  passed the first six shared process cases before V3 integration.
- [CI #80](https://github.com/KleeCat/claude-network-guard/actions/runs/41572771779)
  failed native compilation on C4459 settings-name shadowing. The warning remained
  enabled; the fixture constant was renamed.
- [CI #81](https://github.com/KleeCat/claude-network-guard/actions/runs/41573321134)
  passed eight shared process cases and V3 default compilation on `3dae56c`.
- [CI #82](https://github.com/KleeCat/claude-network-guard/actions/runs/41574766908)
  passed the new nine-case native fixture, event matching and standalone adapters,
  but V3 default compilation failed because IPv6 table types were hidden by its
  first include order. Including `ws2tcpip.h` before `iphlpapi.h` fixed this; #83
  also includes the explicit close-completion regression.

The [source manifest](a750p0_shared_core_manifest.json) binds 16 shared C++ files
and V3. Current V3 SHA-256 is
`85A7184D4112B9A0B3EF901917C86E999BED68120582F57E0B09D0B2A2C8D862`
(76,965 bytes). Manifest SHA-256 is
`624FDE8C04628ABFED70E0620BED4646655C1ECAFA35DC7B0E6A41860B3D25E8`.

## Current boundary after the approved compiler review

The previously proposed [compile-only review](A750P0-V3-WRITER-COMPILE-ONLY-REVIEW-REQUEST-2026-11-03.md)
was explicitly approved and completed. The full Writer branch now passes strict
MSVC object compilation through an exact temporary one-line barrier removal.
The repository barrier and all runtime authorization controls remain unchanged.
This closes the compiler integration gap only. Linking or executing a candidate,
real listener/traffic tests and active WFP experiments remain outside this grant.
