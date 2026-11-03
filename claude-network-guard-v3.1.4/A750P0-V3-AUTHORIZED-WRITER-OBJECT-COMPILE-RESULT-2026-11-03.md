# V3 authorized Writer object compilation — 2026-11-03 JST

**Completed within the user's explicit compile-only grant. CI #85 passed all four
jobs. The complete V3 Writer branch compiled with MSVC `/W4 /WX /EHsc /std:c++17 /c`.
No Writer executable was linked, executed, uploaded or deployed.**

## Authorization and exact input

The user explicitly approved the [pinned object-compilation request](A750P0-V3-WRITER-COMPILE-ONLY-REVIEW-REQUEST-2026-11-03.md),
including necessary compiler corrections/retests. That grant is separate from A732
runtime approval; `a732_wfp_guest_approval_manifest.json` remains `NOT_GRANTED`.

[CI #85](https://github.com/KleeCat/claude-network-guard/actions/runs/41577707925)
ran on `f3a171b0c7d46533c957470fe2c3744eb6a35a52`.
The candidate/shared C++ files remained byte-identical to reviewed code `e445850`;
no candidate source correction was needed for Writer compilation.

| Evidence | Recorded value |
|---|---|
| Original V3 SHA-256 | `85A7184D4112B9A0B3EF901917C86E999BED68120582F57E0B09D0B2A2C8D862` |
| Original V3 bytes | 76,965 |
| Shared manifest SHA-256 | `624FDE8C04628ABFED70E0620BED4646655C1ECAFA35DC7B0E6A41860B3D25E8` |
| Shared files copied unchanged | 16 |
| Temporary source SHA-256 | `5E042DB97A7D9F99023327D08AAB0070A4274009ACC36C4F13FB9498412A89AA` |
| Temporary source bytes | 76,810 |
| Temporary delta | Exactly one reviewed 155-byte `#error` directive removed |
| COFF object SHA-256 | `8F1FE3C2D835AE1CC62DB43C3CC2A8C911FBD41C943767B4C6C2E3F8F6F49552` |
| COFF object bytes | 1,603,558 |
| Object disposition | Verified as AMD64 relocatable COFF, then deleted with the temporary source tree |

The object hash identifies this run's deleted intermediate; it is not a released
artifact or a reproducible-build claim. Full evidence is in the
[Writer object-review job](https://github.com/KleeCat/claude-network-guard/actions/runs/41577707925/job/125725086208).

## Implemented review path

The dedicated manual `windows-v3-writer-object-review` job runs on a disposable
Microsoft-hosted Windows runner. `a750p0_v3_compile_review.py` verifies the pinned
manifest, all 17 inputs and their quoted include graph before creating its own
temporary directory. It preserves every shared file byte and removes exactly the
reviewed barrier line from the candidate copy. The tracked source is unchanged.

The compiler command uses both explicit Writer macros and `/c`, with `CL` and
`_CL_` cleared after MSVC environment setup. It has no linker/output-executable
argument. Postchecks verify the original files, exact temporary source delta,
expected output set and an AMD64 COFF header rather than a PE image.

An always-running cleanup step removes only a directory whose ownership marker
matches the current run, attempt and job. A pre-existing destination or another
run's directory is preserved. Partial compiler output is also removed on failure.
Fourteen fabricated-file regressions exercise these boundaries without compiling
or executing a Writer locally.

Actual successful markers include:

```text
A750P0_V3_REVIEW_ONLY_ONE_BARRIER_LINE_REMOVED=True
A750P0_V3_WRITER_OBJECT_COMPILED_NOT_LINKED_OR_EXECUTED=True
A750P0_V3_TRACKED_WRITER_BARRIER_UNCHANGED=True
A750P0_V3_REVIEW_TEMPORARY_COPY_AND_OBJECT_REMOVED=True
```

## Failure retained and final validation

[CI #84](https://github.com/KleeCat/claude-network-guard/actions/runs/41577539369)
failed before the first Writer compilation: a Windows test compared a temporary
8.3 path with its canonical long path. The fixture now resolves its temporary root
before comparison. Production path restrictions were not weakened. The actual
Writer source needed no compiler correction.

CI #85 passed all four jobs:

- Ubuntu: 353 existing + 35 shared/V3/compile-review checks = **388 Python checks**.
- Writer job: all 14 scope checks, complete Writer object compilation with strict
  warnings, original/temp source verification, COFF verification and owned cleanup.
- Existing C++ tests: 481 matrix, 57 six-key, 68 pipeline and 117 event-matching
  fabricated cases = **723** logical cases. Python drivers overlap this count.
- Existing Windows process fixtures: **4 + 9 = 13** real WFP-free process cases.
- V1/V2/V3 default-read-only compilation, adapter object checks, PS 5.1/7,
  read-only observer import/manifest checks and manual-only workflow guard passed.

## What this establishes

The full V3 Writer conditional branch and shared Windows SDK interfaces compile
together under strict MSVC diagnostics. This closes the previous integration
syntax/type-check gap. It does not establish linker resolution or runtime behavior.

No candidate was linked or run; no listener, WFP adapter or network probe was
executed by this newly authorized job. The existing WFP-free process fixtures in
other jobs remain their own previously authorized scope. The existing read-only
observer artifact is unrelated to the Writer; this Writer job uploads nothing.

Actual WFP matrix execution remains **0/30**, live filtering and recovery remain
unverified, and metadata matching remains distinct from PID-level attribution.
Hard scheduling guarantees, the address-mismatch branch, real audit rollback and
O322 digest acceptance remain open. Production remains `NO_GO`. Linking or runtime
experiments would be separate work outside this compile-only grant.
