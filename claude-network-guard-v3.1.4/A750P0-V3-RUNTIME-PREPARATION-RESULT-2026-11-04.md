# V3 runtime preparation validation — 2026-11-04 JST

This is the historical CI #91 preparation record. No Writer was executed during those preparation checks. A later explicitly approved HOST/Guest operation did not return a Guest result and triggered the designated VM emergency-off; candidate execution and actual call count are unknown. See the [first authorized operation result](A750P0-V3-FIRST-AUTHORIZED-OFFLINE-ATTEMPT-RESULT-2026-11-04.md).

The identities below describe the exact blocked proposal that was approved and staged for that attempt. Later source diagnostic fixes change a future package identity, not the historical approved package. Repository defaults and A732 remain `NOT_GRANTED`; the user's separate one-operation approval is recorded in the operation result. Production remains `NO_GO`.

## Current source and package identity

| Input | SHA-256 | Bytes / scope |
| --- | --- | --- |
| V3 candidate | `B9350FB93522C0506823E298FD384581BA5C2836B7AEFF71E0CD861AC8B1CFAA` | 76,874 |
| Shared manifest | `8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79` | exact 17 build inputs |
| Runtime proposal JSON | `82C24EB9E7B7F8B3FF8869ADA606851255F3BAA8B3EC484DCCDF676F389223D9` | unapproved proposal; future observations null |
| Canonical runtime scope | `23DF74B9F8FE5C07975E1AD8776F407C880ECEB3C89CD93A148151420DD27E56` | single fixed offline observation |
| Blocked source-package index | `7C1B2BA93B3B8A1F684782CD625986148947D28F16EFE48318F488E7ECD39456` | 21 payload files + index, no EXE/OBJ |

The source package is deterministically generated from `fa0b30d2f961d362f7cedd90074ba3d0655f26a6`. Later documentation changes do not enter its payload. The fixed proposal remains immutable after approval; the approved message and new activated-package SHA belong to a separate operation receipt.

## Implemented preparation

- Export actual probe bytes reversibly as bounded hexadecimal. Preserve raw output together with the existing PID, creation FILETIME, UTC interval, output length and exit status. Add explicit engine-observer return and phase/close attempted flags.
- Validate a strict runtime proposal against exact source hashes, fixed GUIDs, both probe identities, ordered 30 calls, wait budgets, unobserved future fields and conservative claim boundaries.
- Review raw stdout offline by recalculating the planned outcomes and checking initial/final absence, phase/worker/supervisor cleanup, listener cleanup and existing-event observer cleanup. Oversized input is explicitly truncated and never assigned a misleading full-file hash. This parser cannot prove the transcript's origin or the actual VM isolation.
- Prepare dormant HOST and Guest operation scripts with exact package, VM, process and output identities. A failed candidate or unverified build/process containment requires HOST rescue; stopping a parent does not become proof of empty Jobs or six-key recovery.
- Keep the runtime, emergency-VM-off and package-activation gates closed. Stage-approved preparation is itself gated before file access. Its pure tested transform changes exactly three script gates in a new source-only copy and verifies every output byte; it never accesses a VM or executes a script body.
- Retain failures without automatic retry, snapshot restoration or VM restart. The designated old checkpoint predates tool/probe installation. Export bounded text evidence only; a VM emergency-off leaves Guest evidence on disk pending retrieval.

The proposed operation, exact commands, limits and requested consent are in the [single offline runtime review request](A750P0-V3-SINGLE-OFFLINE-RUNTIME-REVIEW-REQUEST-2026-11-04.md).

## Validation

[CI #90](https://github.com/KleeCat/claude-network-guard/actions/runs/41762803620), source `29841c0`, passed all five jobs: 450 Python checks, 728 fabricated C++ cases, 13 real Windows process cases without WFP/network calls, strict full Writer compile/link/PE/import inspection, and owned temporary cleanup. It validated the current candidate's raw-output and close-state changes. The Writer was not executed.

[CI #91](https://github.com/KleeCat/claude-network-guard/actions/runs/41764806257), source `fa0b30d2f961d362f7cedd90074ba3d0655f26a6`, **passed all five jobs**:

| Job | Result and direct evidence |
| --- | --- |
| `static-contracts-and-approval-guard` (`126360580281`) | 353 + 121 = 474 Python checks; 48 manual-workflow guard and unchanged-source check passed |
| `windows-readonly-default-compile-only` (`126360709272`) | Existing 62 and current 86 Python checks passed without skips; HOST pure checks, 40 Guest cases and 6 package cases each passed on Windows PowerShell 5.1 and PowerShell 7; default V1/V2/V3 and read-only observer/import/manifest checks passed |
| `windows-independent-supervisor-fixture` (`126360709284`) | 13 real Windows process scenarios without WFP/network calls and 728 fabricated C++ cases passed; source unchanged |
| `windows-v3-writer-object-review` (`126360709244`) | 14 scope tests and strict complete Writer `/c` passed; owned copy/object deleted |
| `windows-v3-writer-link-review` (`126360709197`) | Strict Writer compile/link/PE/import checks passed; Winsock ordinals resolved against the same hashed runner DLL; owned temporary tree deleted |

Windows regenerated the exact blocked proposal index `7C1B2BA93B3B8A1F684782CD625986148947D28F16EFE48318F488E7ECD39456`, matching the local package. The literal result marker was `V3_RUNTIME_DRIVERS_TESTED_WITH_ALL_RUNTIME_GATES_CLOSED=True`.

The link job's temporary EXE was 532,992 bytes, SHA-256 `BA42D67FB95BB588842840C7C5BA8CA6EBF9CA54AC90DBAB8DE80BCC94CD98E1`; its temporary object was 1,607,042 bytes, SHA-256 `0FF443210816A8AA5AFE1451A609853DA1A2E73988A3EA78C0F06E1D4D5A09F0`. The separate object-only job produced 1,607,046 bytes, SHA-256 `6B00C6B2F43E54AD28930228102D4B2FF49BBD2E7C68C7F811C8019C7BEFE8BB`. These are historical cloud-build identities, not Guest runtime artifacts. Successful cleanup markers were `A750P0_V3_LINK_REVIEW_TEMPORARY_TREE_REMOVED=True` and `A750P0_V3_REVIEW_TEMPORARY_COPY_AND_OBJECT_REMOVED=True`; neither job executed or uploaded the Writer.

The Ubuntu suite passed **474 Python checks** (`353 + 121`). Fabricated C++ counts are matrix 481, six-key 57, experiment 73 and event matching 117 = **728**; Python drivers overlap the C++ tests, so these totals are not additive independent cases. The Windows WFP-free fixture passed its original four and shared nine actual process scenarios = **13**.

Local Windows PowerShell 5.1 passed the HOST pure parameter/closed-gate checks, **40** Guest constructed cases, and **6** source-package filesystem cases. The valid-package case found a real compatibility defect: `.Parent` returns a plain .NET `DirectoryInfo`, which does not retain the provider's `PSIsContainer` note property. All three HOST parent-walk sites now use the .NET directory type; the positive case and altered-source/extra-file negative cases passed afterward. Only pure functions and closed entries ran.

A separate final read-only review checked both drivers' failure control, precise rescue identity and future exact-three-gate activation. It found no additional material blocker after the parent-directory fix. Earlier independent evidence review found the event-observer cleanup and oversized-prefix-hash gaps; both are corrected and covered by negative cases. Its portable test used the candidate's actual C++ print function with fabricated callbacks and produced 30 parseable records; this establishes format compatibility, not real WFP execution.

## Limits retained

Expected candidate exit 3 is `INCONCLUSIVE`, including when 30 records are behaviorally consistent. Net-event metadata does not contain PID; no metadata match establishes process attribution. Loopback-only traffic does not cover the IPv4 address-mismatch branch. TIME_WAIT or other remaining endpoint rows keep listener cleanup unverified. Software budgets and hosted process timings do not prove the requested 60-second operating-system hard deadline.

The first proposed run does not change audit or event-collection settings or collect fresh O322 policy digests. The historical digest covers six policy collections and an option fingerprint, not a full WFP-state hash. No production protection is deployed.
