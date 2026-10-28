# A.7.18 — FIX11 post-I/O deadline return gate (2026-10-28 JST)

**Status: candidate only; NOT RUN; NOT production-ready.** A.7.17 FIX10 remains unchanged. No WFP program, VM, host firewall, Claude, Clash, WSL or network was touched.

## Finding

The FIX10 probe loop captures `started = GetTickCount64()` after resume and checks `GetTickCount64() - started >= 8000` **only at the beginning of each iteration**. It then performs synchronous `PeekNamedPipe` and potentially `ReadFile`, followed by a zero-time child wait. If an API stalls beyond the deadline but returns with both child exited and pipe closed, the loop exits without checking the clock again, and a late result can be returned as a successful probe. This is a source-derived risk, **not a reproduction on real Windows**.

The 8000 ms duration has never been a verified hard whole-operation wall clock. It starts after child process creation, Job assignment and resume. Separate cleanup may wait up to 5000 ms, and other synchronous calls can also take time. Windows scheduling adds uncertainty.

## Narrow FIX11 candidate

- Path: `wfp_lab/CNG-WfpLab-FIX11-PostIoDeadlineGate-NotRun.cpp`
- Immutable FIX10 source SHA256: `72A6B50AE64436B47BF6273C4F584F0D5820EC7B7637F5F6D5B33B8FC506CBDC`.
- FIX11 candidate SHA256 (UTF-8): `FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596`.
- Apart from the first-line FIX10-to-FIX11 descriptive comment, the only source delta is a post-loop `GetTickCount64() - started >= kProbeTimeoutMs` check **before `GetExitCodeProcess`**, raising `LAB_ONLY: pinned probe deadline exceeded after pipe I/O; scoped cleanup required`. The existing `catch` path calls `FinalizePinnedProbe`, which requests exact-child stop, Job closure and direct-child exit confirmation, with FIX10 cleanup diagnostics.
- No change to WFP filters, lab guards, application identity hash, expected probe digest, timeout constant, Job assignment, production config, or network API surface.

## Validation evidence and limitations

- Re-fetched actual main branch at commit `5c0b9f0430b95df3d4cbcc406ea658145a061b3a`; the source file matched the FIX10 pinned SHA256 before constructing FIX11.
- SHA256 was computed on exact candidate source bytes and the new file was committed on top of that specific HEAD using a non-force ref update.
- **Not performed:** Windows compiler build, real Win32 pipe-stall reproduction, WFP-free fixture execution, full WFP code execution, or any CI run. The previous successful A.7.17 run **does not test FIX11**.
- **Residual critical gap:** this post-I/O check does NOT interrupt an already blocked synchronous `PeekNamedPipe` or `ReadFile`; it only rejects stale success *if/when* those APIs return. It does not bound the outer operation or prove process-tree termination.
- **Next safe step:** add source-pinned WFP-free Windows fixtures with a controlled delayed pipe operation and independent watchdog, verify late success is rejected, then compile full FIX11 in read-only and gated modes without running them. The separate question of truly interruptible I/O requires a further design, not an unsupported hard-timeout claim.

**Decision: production NO-GO; lab writer execution NOT AUTHORIZED.**
