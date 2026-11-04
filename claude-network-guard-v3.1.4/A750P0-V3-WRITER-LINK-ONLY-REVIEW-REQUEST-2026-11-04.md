# V3 Writer link-only review request — 2026-11-04 JST

**Prepared, not approved or executed.** The new
`windows-v3-writer-link-review` job is unconditionally disabled with
`if: ${{ false }}`. Its separate helper also refuses command-line operations while
`LINK_REVIEW_AUTHORIZATION` is `NOT_GRANTED`. The previously approved
[object-compilation review](A750P0-V3-AUTHORIZED-WRITER-OBJECT-COMPILE-RESULT-2026-11-03.md)
remains a separate, completed scope.

## Decision and exact input

The next integration question is whether the complete Writer object resolves all
of its Windows SDK and runtime symbols into an ordinary executable. Object-only
compilation cannot establish this. This proposal only creates and inspects that
executable on a disposable Microsoft-hosted Windows runner, then removes it.

The user's [previous approval](A750P0-V3-WRITER-COMPILE-ONLY-REVIEW-REQUEST-2026-11-03.md)
explicitly **“does not grant linking”**. A general continuation has therefore been
used to prepare this review, without enabling or running its linking job.

The initial inputs remain byte-identical to the successfully object-compiled
candidate at `e4458508a6b2e8ab9baf841f1a5c8f48a68615e2`:

| Input | Identity |
|---|---|
| V3 candidate | `wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp` |
| Candidate SHA-256 | `85A7184D4112B9A0B3EF901917C86E999BED68120582F57E0B09D0B2A2C8D862` |
| Candidate bytes | 76,965 |
| Shared manifest SHA-256 | `624FDE8C04628ABFED70E0620BED4646655C1ECAFA35DC7B0E6A41860B3D25E8` |
| Shared C++ inputs | 16 unchanged files |

The tracked Writer barrier, V1/V2 identities and A732 `NOT_GRANTED` are preserved.
Approval would enable only this separate review job and its helper gate.

## Prepared operation

1. Use the existing manual-only workflow with repository `contents: read` and a
   Microsoft-hosted `windows-2022` runner. The new job has an eight-minute cap.
2. Revalidate all 17 input hashes and their include graph. Create a new, dedicated
   directory under `RUNNER_TEMP`, with the current run/attempt/job ownership
   marker. Never overwrite an existing directory or clean another run's files.
3. Copy the pinned inputs and remove only the same single reviewed `#error`
   directive from the temporary candidate. Preserve every tracked source byte.
4. Clear `CL`, `_CL_`, `LINK` and `_LINK_`. Compile with strict MSVC `/W4 /WX`
   and `/c`, with both Writer macros, to a temporary `writer-review.obj`.
5. Link only that object with `Fwpuclnt.lib`, `Rpcrt4.lib`, `Advapi32.lib`,
   `Iphlpapi.lib` and `Ws2_32.lib`, using the ordinary Console CRT entry point:

   ```bat
   link /nologo /WX /MACHINE:X64 /SUBSYSTEM:CONSOLE /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT /MANIFEST:EMBED /OUT:"<owned-temp>\writer-review.exe" "<owned-temp>\writer-review.obj" Fwpuclnt.lib Rpcrt4.lib Advapi32.lib Iphlpapi.lib Ws2_32.lib
   dumpbin /imports "<owned-temp>\writer-review.exe" > "<owned-temp>\writer-imports.txt"
   ```

6. Inspect the PE32+ AMD64 Console executable as file data, verify its entry point
   and mitigation flags, and check required Writer/listener/supervisor imports.
   Reject unexpected DLLs or imports for engine-option changes, audit changes,
   registry writes, services, shell launch, WinHTTP or WinINet. Log the complete
   accepted import list, source identities and output hashes. Static imports
   describe linkage; they do not establish runtime behavior.
7. Verify the original sources and the exact temporary-copy delta again. Accept
   only the explicit source, receipt, owner, object, executable and import-list
   file set. An `always()` step removes only the directory owned by this run,
   including partial compiler/linker output on failure. Publish no Writer binary.

The workflow contains no invocation of `writer-review.exe`. The original
object-only job is unchanged and the link job cannot run until both explicit
gates are changed after approval. Preparation tests use fabricated files and
import text; they do not invoke a compiler or linker.

## Requested scope and result limits

Approve the cloud-only compile/link/inspect/delete loop above, including ordinary
source or link corrections and revalidation needed to complete that same loop.
Any corrected input must be re-pinned and its changes recorded before retesting.
This would not authorize executing the executable, publishing or deploying it,
accessing HOST/Guest, starting listeners or probes, calling WFP, changing audit
policy, or changing network/firewall/Clash settings.

Actual WFP matrix execution remains 0/30. A successful future link would not prove
real filtering or recovery, independent PID attribution, the address-mismatch
case, a hard scheduling deadline, audit rollback or production protection. A732
stays `NOT_GRANTED` and production stays `NO_GO`.

## References

- [MSVC linker overview](https://learn.microsoft.com/cpp/build/reference/linking)
- [Linker `/MANIFEST` options](https://learn.microsoft.com/cpp/build/reference/manifest-create-side-by-side-assembly-manifest)
- [PE/COFF format](https://learn.microsoft.com/windows/win32/debug/pe-format)
- [DUMPBIN `/IMPORTS`](https://learn.microsoft.com/cpp/build/reference/imports-dumpbin)
