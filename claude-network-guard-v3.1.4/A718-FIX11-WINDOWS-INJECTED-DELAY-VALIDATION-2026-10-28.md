# A.7.18 — FIX10 vs FIX11 post-I/O delayed-return Windows validation

**Date:** 2026-10-28 JST. **Result:** scoped Windows synthetic fixture PASS, source/audit PASS, full FIX11 compile-only PASS. **Production:** NO-GO. **WFP binaries:** NOT RUN.

## Scope and immutable source inputs

- FIX10: `wfp_lab/CNG-WfpLab-FIX10-ExplicitCleanupStatus-NotRun.cpp`, SHA256 `72A6B50AE64436B47BF6273C4F584F0D5820EC7B7637F5F6D5B33B8FC506CBDC`.
- FIX11: `wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp`, SHA256 `FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596`.
- Original reviewed A.7.16 WFP-free Win32 template: SHA256 `86D525D282B9931F3B55DCF039C89326E44A3CE54F5181E5E6F8217CB2FBE385`.
- The candidate difference is the FIX11 first-line descriptive comment and ONE extra deadline check after the pipe-pump loop and before `GetExitCodeProcess`. The 8000ms constant, Job controls, source-pinned subprocess identity, network/WFP gates and FIX10 cleanup semantics are unchanged.
- `a718_verify_pipe_deadline.py` uses the pre-existing A.7.16 extraction generator, compares exact pinned source bytes, inserts the real source helpers verbatim, and injects ONE test-only `HookPeek`. No production/source modification is made to make timing reproducible.

Generated WFP-free fixture SHA256, from Ubuntu runner:
- FIX10: `69C800F947756F391186D9281E503FFBB6021F7BB830E8FB11AFD0E913221CE1`.
- FIX11: `68E59B72FD6BD4D1DF88AFBDD82C2BC0B9FE2FA5E73AE13A198E5AF537A46836`.

## Experiment and unambiguous limitations

The self-fixture launches its **own** disposable EXE with `--a716-nonzero` (expected exit code 7, empty stdout). A fixture-side wrapper delays the first `PeekNamedPipe` invocation with `Sleep(8250)`, allowing the child and writer to terminate. When the delayed call completes, both pipe and child are finished.

This is a **synthetic delay injected before the real PeekNamedPipe call**, **NOT** proof that Windows `PeekNamedPipe` actually blocked for 8.25 seconds. It demonstrates the return-gate logic only:

- FIX10: `A718_FIX10_RETURNED_SUCCESS_AFTER_8000MS` — returned exit code 7 as if the deadline had not elapsed.
- FIX11: `A718_FIX11_REFUSED_LATE_SUCCESS` — rejected the stale success, raising `LAB_ONLY: pinned probe deadline exceeded after pipe I/O; scoped cleanup required`.
- The test independently checks observed elapsed monotonic time at least 8000ms, exactly one delay, Job ownership/close and child exit. The existing 19 scenarios cover normal/burst output, size cap, timeout, held/detached descendants, lifecycle failures, and combinations of denied termination and Job-close failure.
- There are **20 scenario types**, each executed with two source variants, i.e. **40 executions**, not 40 independent types. Six fixture-only rescue operations per variant occur after candidate assertions and are NEVER counted as candidate cleanup or production behavior.

## CI evidence

Successful run: https://github.com/KleeCat/claude-network-guard/actions/runs/40625585630

- CI test commit SHA `e5f7ede7fa65e095c328826cec7ffb5a4bd3b3c5`; run event `push`, completed SUCCESS at **2026-10-28 03:17:45 UTC / 12:17:45 JST**.
- Ubuntu: **109/109** Python tests; source pins, exact FIX11 scope and synthetic guardrail suite pass. New A.7.18 source test module: 14 tests.
- Windows: same 14 source tests pass; FIX10 and FIX11 WFP-free fixtures each compile with MSVC `/W4 /WX`; PE imported functions inspected before execution and no WFP/WinHTTP/Winsock-related import allowed.
- Windows fixture runtime: **20/20 cases FIX10 and 20/20 cases FIX11**, exact 20 unique-case markers per variant, six independently identified fixture rescues per variant, correct FIX10 and FIX11 deadline markers.
- Full FIX11 **read-only** and **lab-gated** executables compiled separately with MSVC; their imports inspected. **Neither full executable was executed**, neither was uploaded, and the run's artifacts list is **empty (0)**.
- Preliminary run https://github.com/KleeCat/claude-network-guard/actions/runs/40625499934 **FAILED BEFORE WINDOWS** because the test generator still searched for an already substituted extraction marker; corrected in the verified test commit. Do not mislabel that failed run as passed.
- The scoped one-shot `push` bootstrap was removed via safety commit `41d22bfef2d294741f1a7ec9ef6bf08b2c7006e1`. The final manual-only workflow audit was made future-dispatch-compatible via commit `6071f1d67d7926ce20f4072619a2c54d0232f63e`. CI's static guardrail independently confirmed all workflows would be manual-only after removing that single reviewed bootstrap. The A.7.18 workflow neither uploads artifacts nor executes a full WFP binary.

## Remaining hard-timeout blocker

This experiment proves **post-return rejection** of a stale result. It does **not** prove:
1. `PeekNamedPipe` or `ReadFile` cannot remain stuck in a synchronous call beyond the deadline.
2. An absolute 8-second wall-clock bound on `RunPinnedProbe`, process creation, Job setup, and the up-to-5000ms final process wait.
3. Independent termination of every Job descendant; Job-close return is not a per-descendant wait.
4. WFP event attribution, WSL/proxy/IPv6/Fake-IP behavior, or actual production network protection.

Microsoft documents that `PeekNamedPipe` may block on a synchronous handle in a multithreaded application:
https://learn.microsoft.com/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe

Microsoft also documents that anonymous pipes created with `CreatePipe` **do not support overlapped I/O**; simply setting an `OVERLAPPED` structure on the current pipe is therefore not a validated solution:
https://learn.microsoft.com/windows/win32/ipc/anonymous-pipe-operations

Possible future **design explorations only**: an explicitly ACL- and scope-controlled overlapped named pipe with event-driven deadlines and verified cancellation; or a dedicated, supervised synchronous reader thread with bounded cancellation and join. Both require independent WFP-free Windows tests and ownership proofs before any candidate can be credited with a hard timeout.

**Decision:** FIX11 correctly rejects late completion in the synthetic test; still **NOT** a verified hard-timeout fix. CNG v3.1.4 production **NO-GO**. No host/VM/WFP writer execution is authorized.
