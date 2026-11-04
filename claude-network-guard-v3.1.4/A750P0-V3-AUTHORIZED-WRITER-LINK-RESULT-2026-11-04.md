# V3 authorized Writer link-only result — 2026-11-04 JST

The user's explicit compile/link/inspect/delete grant is complete. [CI #89](https://github.com/KleeCat/claude-network-guard/actions/runs/41760046013) passed all five jobs on `1c532f867e80b6e0f712bf8c19586029d717bdd9`. The complete Writer compiled and linked with strict diagnostics; PE and import checks passed. No Writer was executed, uploaded or deployed. Its temporary source, object, executable and diagnostic files were deleted.

## Exact evidence

The candidate and all 16 shared inputs remain identical to `e445850`. Only the approved single 155-byte barrier directive was removed from a temporary copy; tracked source retains the barrier.

| Evidence | Value |
|---|---|
| Original V3 SHA-256 | `85A7184D4112B9A0B3EF901917C86E999BED68120582F57E0B09D0B2A2C8D862` |
| Original / temporary bytes | 76,965 / 76,810 |
| Temporary SHA-256 | `5E042DB97A7D9F99023327D08AAB0070A4274009ACC36C4F13FB9498412A89AA` |
| Shared manifest SHA-256 | `624FDE8C04628ABFED70E0620BED4646655C1ECAFA35DC7B0E6A41860B3D25E8` |
| Object bytes / SHA-256 | 1,603,554 / `F2E8F1EF3583502B5910B1A7BA9DFB64483B1AA828475DA2B909B6429F379DF0` |
| EXE bytes / SHA-256 | 531,456 / `0E2A6A234C26007BA39466413832025D8BCD4AE969B0E15C4F6A8E6FC8BED164` |
| Runner Winsock DLL bytes / SHA-256 | 524,416 / `51B6BF808E617F9532459305BC958DA43E5B4CE3C1B32CE3CABF7C37FB307EA4` |

These output hashes identify deleted intermediates from this run, not released artifacts or reproducible-build results. [The link-review job](https://github.com/KleeCat/claude-network-guard/actions/runs/41760046013/job/126345474935) retains the complete import/export text and successful markers:

```text
A750P0_V3_WRITER_LINKED_NOT_EXECUTED_OR_UPLOADED=True
A750P0_V3_LINK_REVIEW_TRACKED_BARRIER_UNCHANGED=True
A750P0_V3_LINK_REVIEW_TEMPORARY_TREE_REMOVED=True
```

The PE32+ AMD64 Console image, nonzero executable entry, NX/ASLR flags, exact output file set and required imports passed. Imported DLLs were fwpuclnt, ADVAPI32, IPHLPAPI, WS2_32 and KERNEL32. No required import or DLL restriction was removed.

## Failure history and correction

[CI #87](https://github.com/KleeCat/claude-network-guard/actions/runs/41759249121) compiled and linked successfully but rejected missing named `WSAStartup`; cleanup succeeded. [CI #88](https://github.com/KleeCat/claude-network-guard/actions/runs/41759526387) retained bounded rejected import diagnostics before cleanup and exposed the actual representation: Winsock imported this function by ordinal.

The verifier now resolves only WS2_32.dll ordinal imports against a static export dump of the same runner's System32 DLL, whose SHA-256 is checked before and after inspection. It does not hardcode ordinal 115. This run resolved 16 imports, including `ws2_32.dll:115:WSAStartup`. Unknown, ambiguous, wrong-DLL and forbidden resolutions still fail. No candidate C++ correction was necessary.

Microsoft documents [import-by-name and import-by-ordinal](https://learn.microsoft.com/windows/win32/debug/pe-format#import-lookup-table) as separate valid encodings. The [DUMPBIN export inspection](https://learn.microsoft.com/cpp/build/reference/dash-exports) reads definitions without running the DLL. Named imports, required APIs and forbidden-capability checks remain enforced.

## Validation and remaining scope

- Ubuntu: 353 existing + 63 integration/review checks = **416 Python checks**.
- Windows: **28** link-review file/workflow regressions and 62 existing synthetic recovery checks passed without skips.
- Existing native fixtures repeated **13 WFP-free Windows process scenarios** and **723 fabricated C++ cases**. Python drivers overlap the C++ count.
- Existing object-only Writer review, default-read-only builds, PS 5.1/7, observer import/manifest checks and 48 manual-only workflow guards passed.

The grant covered the [prepared link-only operation](A750P0-V3-WRITER-LINK-ONLY-REVIEW-REQUEST-2026-11-04.md) and necessary corrections/retests. Reading the runner DLL export table was the static diagnostic correction; it did not execute the DLL or Writer. The original object-only helper/job, V1/V2 and A732 runtime authorization were preserved. Documentation-only updates after CI change no validated code.

Linker resolution is now verified. Actual WFP matrix execution remains **0/30**; listener communication, filtering/close recovery, hard deadlines, PID attribution, address-mismatch coverage, audit rollback and production protection remain unverified. A732 is `NOT_GRANTED`, production is `NO_GO`, and PR #1 remains Draft.
