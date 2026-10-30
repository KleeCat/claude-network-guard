# A750 P0G3 actual HOST/Guest read-only result — 2026-10-30 JST

Reported by operator: `P0G3_CLASSIFICATION=UNAVAILABLE_OR_INCONCLUSIVE` and `P0G3_REASON=READ_ONLY_QUERY_FAILED`.

This does not establish that Security logging was disabled or that the event count was zero. Existing false/zero defaults were not supported by completed queries. The previous script branch became corrupted by duplicate blocks; it must not be executed. This repair preserves fail-closed behavior and adds stage-specific diagnostics. Repeat only after a new Windows CI pass and exact source integrity validation. The operator must explicitly execute any future HOST launcher and provide the Guest administrator credential.

WFP writer: NOT RUN. Audit policy changes: NONE AUTHORIZED. Current authorization: NOT_GRANTED. Production: NO-GO.


## 2026-10-30T08:03Z operator rerun — diagnostic gap

The operator reran the HASH-PINNED, READ-ONLY P0G3 launcher. HOST/Guest integrity, identity and final isolation checks all passed; Guest physical NIC count remained zero. Result was `UNAVAILABLE_OR_INCONCLUSIVE / READ_ONLY_QUERY_FAILED` with `FAILURE_STAGE=CONNECTION_AUDITPOL` and `QUERY_ERROR_CODE=NONE`. This last marker is a diagnostic defect, not proof of an empty Security log: metadata/event queries never ran. The next revision supplies a non-NONE fallback error code, safe exception kind/source line and Windows PowerShell 5.1/7 synthetic behavior regression; until its CI completes, no further HOST/Guest execution should occur. WFP writer remains NOT AUTHORIZED.


### Post-failure diagnostic regression and CI — 2026-10-30

After the operator's 08:03Z read-only run, the diagnostic fallback was corrected: `P0G3_QUERY_ERROR_CODE` cannot remain `NONE` after an exception. The observer now reports fixed-enum `P0G3_ERROR_KIND` and bounded `P0G3_FAILURE_SOURCE_LINE` without raw exception text, file paths, invocation arguments, or event data. The HOST validates those fields and refuses contradictory summaries.

CI [41024461588](https://github.com/KleeCat/claude-network-guard/actions/runs/41024461588) **PASSED**: 196 Ubuntu unit/source/approval/guardrail tests, Windows PowerShell 5.1 and PowerShell 7 synthetic behavior regression, PowerShell parser checks, read-only MSVC compile/link/import inspection, and P0G2 artifact provenance checks. The synthetic tests do not access the Guest or real auditpol/Security-log contents, so the original Guest-side cause is *still unknown*. The workflow trigger was immediately restored to `workflow_dispatch` only; PR #1 remains Draft. The tested HOST source was SHA-256 `FD1D5FAF9945E0FFE14D487BDD80E91A75AEB88A34402E878965EE1860B03E1F` (15,460 bytes, Git blob `0aa549cdb6c446012a533582c85aa0e7481d59a6`); observer SHA-256 `212715CEF52E6678074D5A04EF52FB58F9D048AF960754FA710D7B8F96E4A792` (16,181 bytes, Git blob `9e7b27de920876ab5bae5a61cea8630e860d8895`). No WFP writer, audit-policy mutation, WFP option changes or Guest-network activity has been authorized.

Next operator interaction is one paste-only, in-memory, immutable-source-pinned PowerShell launcher with local Guest credential entry. Do not ask the operator to download or save a separate .ps1 file.

### 2026-10-30T08:14Z real Guest follow-up and guarded null-output fix

Second actual operator run: HOST and Guest isolation guards passed, offline guest had zero physical NICs, exact pinned observer identity passed. Read-only result remained `UNAVAILABLE_OR_INCONCLUSIVE` with `READ_ONLY_QUERY_FAILED`, stage `CONNECTION_AUDITPOL`, `P0G3_QUERY_ERROR_CODE=UNCLASSIFIED`, `P0G3_ERROR_KIND=PARAMETER_BINDING`, `P0G3_FAILURE_SOURCE_LINE=121`. Line 121 is the outer call to `Get-AuditSubcategoryState` and does not prove which inner parameter failed. The protected fix rejects null and empty auditpol output before binding it to the mandatory CSV parser and adds a safe, fixed-name parameter identifier to future diagnostics. Windows CI tests actual read-only `auditpol /get` on a temporary runner, plus synthetic null/empty output in PowerShell 5.1 and 7; CI environment is not the Guest and cannot prove the Guest cause. No Guest audit settings, Security log, network, VM or WFP state are altered. 

### 2026-10-30T08:18Z CI root-cause reproduction

GitHub Windows PowerShell 5.1 CI [41025473398](https://github.com/KleeCat/claude-network-guard/actions/runs/41025473398) reproduced the same `ParameterBinding` error during a real read-only `auditpol /get` call. The exception's allowlisted parameter name was `Lines` at the outer `Get-AuditSubcategoryState` call. A mandatory `string[] Lines` parameter rejected blank/empty CSV input before the converter could filter it. The amended implementation removes blank lines **before binding** and explicitly allows empty-string elements for defense in depth; the return stays inconclusive if auditpol output is unusable. A new synthetic regression covers blank entries, null output and empty arrays in Windows PowerShell 5.1 and PowerShell 7. No Guest or WFP mutation is involved in CI. Results of this updated revision must be separately verified before the operator reruns it.


### 2026-10-30T08:19Z — reproduced root cause fixed and CI PASSED

After the operator's 08:14Z P0G3 result (parameter-binding error at the CONNECTION_AUDITPOL call), Windows PowerShell 5.1 CI also reproduced the native read-only auditpol failure, pinpointing the required `Lines` argument at the CSV parser boundary. The native auditpol report can contain blank lines; the old implementation filtered those lines too late, after PowerShell had already rejected the mandatory string-array parameter. The observer now strips blank records **before** invoking the parser, permits empty strings at its parameter boundary defensively, and still fails closed if no usable report remains.

Final corrected-source [CI 41025645700](https://github.com/KleeCat/claude-network-guard/actions/runs/41025645700) **SUCCESS**: 196 Ubuntu Python tests; Windows PowerShell 5.1 and PowerShell 7 synthetic regressions (null/empty/blank CSV and redacted errors); native read-only `auditpol /get` successfully parsed on BOTH Windows shells; Windows PowerShell parser checks; MSVC read-only compile/link/import audits and artifact binding. Exact observer blob `e688825d5e52376f3b5fd163776aeb168a0337cb`, SHA-256 `2E86338E8846A31204231F28D81D1C23E8FCA52A6413511A7343839CA6E8CBEC`, 17,466 bytes. Exact HOST blob `2a12bfda83f5b58540b42ce63b9f7f078b826cd8`, SHA-256 `754C3B29469D5304D065E4F2FD99522BD4C11A76C9278B1504AF3F26A9D2450A`, 15,727 bytes. The CI did not touch the Guest. Workflow was promptly restored to `workflow_dispatch`; PR #1 remains Draft; approval remains `NOT_GRANTED`; no active WFP writer, VM/network mutation, Security-log or audit-policy modification. The Guest's actual audit state still requires the next human-initiated, read-only host check.


### 2026-10-30T08:33Z — actual Guest schema rejection

Operator's third HOST/Guest run: integrity and isolation checks passed, physical NICs 0. The Lines parameter-binding defect is resolved. New result is AUDITPOL_REPORT_SCHEMA_INVALID, ERROR_KIND=RUNTIME, FAILURE_SOURCE_LINE=24 in the parser, at the CSV column-count guard. No Security-log metadata or event enumeration was reached. This indicates the Guest /r report header does not match the parser's assumed fixed six-column shape. The next parser revision will ignore localized header names, derive the report's 5–7 column count, reapply language-neutral column names in the documented stable order, and explicitly report safe column-count/data-row counts. Tests will cover 5/6/7 columns, localized headers and Japanese settings in both Windows PowerShell 5.1 and PowerShell 7. No Guest changes, audit-policy changes, WFP writes or network probes.
