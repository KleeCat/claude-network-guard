# V3 Writer-branch object-compilation review request — 2026-11-03 JST

**Object-compilation scope explicitly approved by the user on 2026-11-03 JST.**
The user selected “授权” in response to this exact request. Approval covers only
the temporary-copy cloud MSVC `/c` review and necessary source corrections/retests;
it does not grant linking, execution, deployment, Guest access, WFP operations,
network probes or audit changes. A732 remains `NOT_GRANTED`.

The original proposal and original hashes are preserved below. The new manual
`windows-v3-writer-object-review` job and `a750p0_v3_compile_review.py` implement
this scope. The authorized review is now complete: [CI #85 and exact object evidence](A750P0-V3-AUTHORIZED-WRITER-OBJECT-COMPILE-RESULT-2026-11-03.md)
passed on the original candidate without a C++ source correction. The original
proposal below remains the historical approved scope; it is not a new request.

The remaining immediate integration check is syntax/type compilation of the V3
Writer branch. Default-read-only compilation excludes that branch. Shared-module
runtime and adapter object checks therefore cannot establish that the complete
Writer translation unit compiles.

## Exact source under review

- Code commit: `e4458508a6b2e8ab9baf841f1a5c8f48a68615e2`.
- Candidate: `wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp`.
- Candidate SHA-256: `85A7184D4112B9A0B3EF901917C86E999BED68120582F57E0B09D0B2A2C8D862`.
- Candidate size: 76,965 bytes.
- Shared-source manifest: [a750p0_shared_core_manifest.json](a750p0_shared_core_manifest.json).
- Manifest SHA-256: `624FDE8C04628ABFED70E0620BED4646655C1ECAFA35DC7B0E6A41860B3D25E8`.
- The manifest binds all 16 shared C++ source/adapter/fixture files plus V3.
- V1/V2 source identities and the A732 authorization manifest remain unchanged.

## Why a separate decision is required

The existing [P0G3 decision gate](A750P0G3-EVIDENCE-DECISION-GATE-2026-10-30.md)
explicitly says **“writer-enabled compilation/execution still blocked”** and
prohibits a “writer-enabled build.” V3 line 48 retains the unconditional
`CNG_A750P0_WRITER_NOT_READY` preprocessor error. The general instruction to
continue repository work has not been used to remove this specific boundary.

This request is for compiler review only. It does not ask for an active WFP
experiment, Guest access, an audit setting change or an evidence waiver.

## Proposed bounded operation after explicit approval

1. Add a separate manual-only GitHub Actions job on a disposable Microsoft-hosted
   Windows runner, with read-only repository permission and no deployment step.
2. Verify the exact candidate and shared-source hashes before preparing a copy
   under the runner temporary directory. Keep the tracked source barrier intact.
3. In that temporary copy only, remove exactly the reviewed
   `#error CNG_A750P0_WRITER_NOT_READY:` directive. Verify the entire resulting diff
   is that single directive and record the temporary copy's SHA-256. Copy the
   exact shared headers at their relative paths without modifications.
4. Invoke MSVC with `/W4 /WX /EHsc /std:c++17 /c`,
   `/DCNG_ENABLE_LAB_APPLY` and `/DCNG_ACK_LAB_BUILD`. Clear inherited `CL` and
   `_CL_` command overrides. Produce only a temporary `.obj` file.
5. Do not link, execute, upload an executable, deploy to HOST/Guest, open a real
   WFP engine, start listeners/probes, alter audit policy or change network state.
   Do not run either the resulting object or the candidate in any form. Remove
   the temporary object at job completion; no runnable artifact is published.
6. Preserve compiler diagnostics. If ordinary source corrections are needed,
   commit/push them, refresh their immutable identities and repeat only this same
   object-compilation scope. Do not widen it to linking or execution.

Approval would apply only to this compiler-review loop. A732 stays `NOT_GRANTED`;
production stays `NO_GO`; the tracked Writer barrier remains. Every later runtime
or policy-changing operation needs its own case-specific decision.

## Questions this check cannot answer

A passing object compilation would not validate real WFP installation/removal,
listener behavior, traffic filtering, 60-second operating-system guarantees,
independent PID attribution, the untested address-mismatch branch, audit rollback,
or O322's acceptance as a rollback-state digest. Net-event metadata correlation
has no PID field and remains a narrower observation. These limitations are not
waived by a compiler result.

Current implementation and exact CI evidence are in the
[V3 integration record](A750P0-V3-SHARED-LIFECYCLE-INTEGRATION-2026-11-03.md).
