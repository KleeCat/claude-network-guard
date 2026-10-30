# A750 P0G3 — Read-only existing Security-log WFP audit availability


## FINAL P0G3 outcome — 2026-10-30 18:07 JST

**This section supersedes the older “HOST/GUEST OBSERVER HAS NOT RUN” statement below, which describes the earlier source-design phase.** The operator completed the immutable-source-pinned P0G3 read-only run at Guest UTC `2026-10-30T09:07:50.1600662Z` (run tag `20261030T090746Z`).

- Filtering Platform Connection audit: `NONE`; Filtering Platform Packet Drop audit: `NONE` — both disabled.
- Security log: `enabled=true`, total existing log records `3206`. Existing 5152/5153/5156/5157 events in the 1,800-second sampled window: `0`, with metadata and enumeration **completed**.
- `NO_USABLE_EXISTING_AUDIT_EVENTS / NO_EVENTS_AND_BOTH_AUDIT_SUBCATEGORIES_DISABLED`; no usable independent filter attribution was established.
- No audit-policy changes, Security-log writes, WFP object/option writes, network probes, or exported raw event fields. Guest physical NICs 0 and final HOST/Guest isolation guards passed.
- This proves *current audit availability*, not absence of WFP activity. P0G3 read-only work is completed; do not run the same observer repeatedly.
- Actual source/hash, field-level evidence and timing: [P0G3 actual result](A750P0G3-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md). Next disposition: [decision gate](A750P0G3-EVIDENCE-DECISION-GATE-2026-10-30.md).

**Unchanged controls:** the A732 manifest says `NOT_GRANTED`, the active writer remains compile-blocked and not run, production is NO-GO. Future audit policy changes or event-evidence waivers require a separately scoped human authorization/review; this read-only result is not that authorization.

---

**2026-10-30 JST. CORRECTED-SOURCE CI PASSED (190 Ubuntu tests; Windows Server 2022 PowerShell parser checks; MSVC read-only compile/link/import audit). P0G3 HOST/GUEST OBSERVER HAS NOT RUN. No audit-policy, Security-log, WFP, VM or network changes have been made.**

## Why P0G3 follows P0G2

The actual [P0G2 HOST/Guest result](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md) found WFP net-event collection enabled, keyword mask `0`, and zero records in the sampled 30-minute window. The documented mask `0` disables inbound multicast/broadcast collection only; it does not disable outbound or inbound-unicast event collection. P0G2 therefore establishes that the WFP net-event enumeration returned no existing records in that window, not that every WFP telemetry source is unavailable.

Microsoft documents a separate WFP audit channel in the Windows Security log. The relevant existing event IDs include 5152/5153 (packet drop/veto) and 5156/5157 (connection allowed/blocked). The associated audit subcategories are Filtering Platform Packet Drop and Filtering Platform Connection. [Microsoft: WFP auditing and logging](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging) · [Microsoft: Advanced Audit Policy Configuration](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration).

## Read-only scope

The Guest observer is `wfp_lab/A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1`, Git blob `deb99b7fb83e3817ffc413f01025bb2c14d058fc`, SHA-256 `1033087B48C39527A7CAC89C70C2063D46A0D9E652738D6EF3774941CE02829E`, 9,885 bytes. It:

- queries the current two audit subcategory states with `auditpol /get` by stable GUID only;
- queries the existing Security log and existing event IDs 5152, 5153, 5156 and 5157 for a bounded 30-minute window;
- examines typed EventData field presence for process/application, direction, source/destination, protocol, filter runtime ID and layer runtime ID;
- counts complete events and drop events with nonzero filter/layer runtime IDs;
- exports aggregate counts and policy states only; it does not export Application paths, process IDs, addresses, ports, raw XML or raw event payloads;
- reads at most 129 records so the 128-record cap can be detected and treated as inconclusive.

The HOST wrapper is `wfp_lab/A750P0G3-HOST-READONLY-SECURITY-WFP-AUDIT-PREFLIGHT.ps1`, updated on branch `fix/p0g3-auditpol-inclusion-column-20261030`; it pins the corrected observer commit `07fac00461d5ee31fcb5c4767f2830577a4b3252`, Git blob `174c190deed618af8daa18eb333996c7a6397833`, SHA-256 `FF79171E7AE7F9BBF9C67A8F9D877B02B85AA3A995C6696358F1CC3CE6651CA3`, 10,286 bytes. The corrected launcher itself is Git blob `764e8c51a7835a453f840d4b603e4cd3b19ecba1`, SHA-256 `5FBFEF6379D1D45B040AE5D0055EF637735DC7595EB5F54C6355DEFC944C2251`, 12,673 bytes. It verifies the disposable VM/disk/checkpoint/original-lab guard, obtains a Guest administrator credential, executes the observer as a bounded PowerShell Direct job, allowlists only summary output, closes/reopens the session for final Guest identity checks, and reruns the HOST isolation guard. It does not create files in the Guest.

## Important evidence limits

- This check does **not** run `auditpol /set`, `wevtutil sl`, change event log retention, enable auditing, change WFP options, or generate network traffic.
- If either audit subcategory is disabled, the observer reports that state; it does not enable it.
- If access is denied, the log is disabled, the audit policy cannot be parsed, the record cap is reached, or required fields are missing, the result remains unavailable/inconclusive.
- `AVAILABLE_FOR_FUTURE_CASE_REVIEW` means only that existing WFP audit records with the minimum typed fields exist. It is not target-specific and does not prove causal attribution.
- Microsoft notes that permitted-connection event 5156 may not contain an associated filter ID; for TCP, FilterID can be 0 unless certain conditions (such as UserID, AppID, Protocol or Remote Port) are used. Therefore the observer separately counts nonzero filter/layer IDs on drop events and never infers attribution from an allow record alone. [Microsoft: WFP auditing and logging](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging).
- Microsoft documents Filter Run-Time ID in 5152/5157 as a way to identify the filter that blocked a packet/connection, but that runtime ID is not a permanent identifier across changes. It must be interpreted only against the matching time-specific state. On Windows 11 and Windows Server 2022, 5152/5157 also include Filter Origin and Interface Index; P0G3 now counts their presence without exporting values. These fields can help distinguish a firewall rule from a default block filter, but still do not prove that a particular target process was affected. [Microsoft: Filter origin audit log](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation).

## CI and next step

The P0G3 static contracts are `test_a750p0g3_readonly_security_audit_contract.py` and `test_a750p0g3_host_launcher_contract.py`. Corrected-source CI [41019455756](https://github.com/KleeCat/claude-network-guard/actions/runs/41019455756) passed: 190 Ubuntu static/approval/repository tests; Windows Server 2022 PowerShell parser checks for P0G2/P0G3 launchers; MSVC read-only compile-only checks; P0G2 read-only observer link/import audit; and artifact manifest/source binding. The CI confirmed corrected P0G3 observer SHA-256 and byte length. The CI did not execute either P0G3 script or perform any HOST/Guest action. The approval gate remains blocked with 18 missing preflight facts and explicit human review is not automatic. No P0G3 run has occurred.

The A732 authorization manifest remains unchanged with `authorization.state=NOT_GRANTED`. P0G3 does not authorize an active WFP experiment, writer build, audit-policy change or production deployment.

**Status:** `P0G2_ACTUAL_RESULT=NO_USABLE_EXISTING_EVENTS`; `P0G3_OBSERVER_DRAFTED=True`; `P0G3_HOST_LAUNCHER_DRAFTED=True`; `P0G3_PREVIOUS_CI_RUN=40984632333_PRE_CORRECTION`; `P0G3_CORRECTED_CI_RUN=41019455756_SUCCESS`; `P0G3_CORRECTED_CI_TESTS=190_PASS`; `P0G3_WINDOWS_PARSE=True`; `P0G3_HOST_GUEST_EXECUTED=False`; `P0G3_OBSERVER_SOURCE_SHA256=FF79171E7AE7F9BBF9C67A8F9D877B02B85AA3A995C6696358F1CC3CE6651CA3`; `P0G3_OBSERVER_SOURCE_BYTES=10286`; `P0G3_HOST_LAUNCHER_SHA256=5FBFEF6379D1D45B040AE5D0055EF637735DC7595EB5F54C6355DEFC944C2251`; `P0G3_HOST_LAUNCHER_BYTES=12673`; `P0G3_EXECUTED=False`; `AUDIT_POLICY_CHANGED=False`; `WFP_WRITES=0`; `NETWORK_PROBES=0`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.


## 2026-10-30 P0G3 post-failure repair (repository-only)

The operator's actual read-only P0G3 result was `UNAVAILABLE_OR_INCONCLUSIVE / READ_ONLY_QUERY_FAILED`. The previous script initialized Security-log flags to false/zero, which cannot be treated as observations after auditpol fails. The subsequent branch tip also contained accidentally duplicated/incomplete script fragments and could not be trusted even though an earlier CI run passed. The repaired observer is pinned by a fresh commit and SHA-256; `UNKNOWN` now represents unobserved metadata, and diagnostic stage/error output is allowlisted. The HOST launcher checks classification/count consistency and does not infer event attribution. No audit policy, WFP, VM, or network write is authorized; `authorization.state=NOT_GRANTED`; production NO-GO. CI results must be attached separately after this commit is tested. Do not run the old pinned HOST launcher.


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

### 2026-10-30T08:43Z localized auditpol schema parser — CI PASSED

After the 08:33Z Guest result failed at the six-column schema guard, the observer was changed to ignore translated header names and reapply language-neutral headers using the documented stable ordinal columns. It accepts 5, 6 or 7 fields (GUID index 3, inclusion index 4), validates matching row widths, and emits only aggregate column/data-row counts for diagnostics. English, Chinese/French header-label samples, Japanese inclusion strings, and 5/6/7-column reports are covered by Windows PowerShell 5.1 and PowerShell 7 synthetic tests. GitHub Actions [41028314623](https://github.com/KleeCat/claude-network-guard/actions/runs/41028314623) PASSED: 196 Python tests, dual-shell synthetic regression, real read-only auditpol /get on CI in both shells, parser checks, and read-only MSVC checks. New observer blob `62269db038accc89e4a8c5c42d9231de30e9c00f`, SHA-256 `760D555C4DAA2720A1032FD032C957DC4D31FEEF21E9B6C3F412187A7DCF1FAE`, 19,978 bytes. CI runner is not the Guest; the Guest's actual audit state remains unknown until the next run. No audit settings, Security log, VM, network or WFP state was changed. Workflow restored to manual-only; PR remains Draft; production NO-GO.

### 2026-10-30T08:46Z final pinned parser verification

Final immutable-source run [GitHub Actions 41028600942](https://github.com/KleeCat/claude-network-guard/actions/runs/41028600942) completed SUCCESS after the observer and HOST pins were finalized. Ubuntu safety/source suite: 196 tests OK, approval gate remains NOT GRANTED and every workflow is manual-only. Windows PowerShell 5.1 and PowerShell 7 both passed the native read-only `auditpol /get` smoke and the synthetic 5/6/7-column localized-header, Japanese setting, blank-row and malformed-width tests. Windows parser checks and read-only MSVC compile/link/import checks passed. Exact observer SHA-256 `760D555C4DAA2720A1032FD032C957DC4D31FEEF21E9B6C3F412187A7DCF1FAE`, 19,978 bytes; exact HOST SHA-256 `5D6CFF86B726290A59253969E244D34A8034D07991550E95C9E1D8085850304C`, 16,018 bytes. CI runner is not the isolated Guest. Next run is still required to read the Guest's actual audit state and event window; the current Guest state is not yet known. No audit-policy changes, Security-log writes, WFP changes or network probes were performed. PR #1 remains Draft and unmerged; production NO-GO.


### 2026-10-30T08:48Z Guest report remains single-column — bounded delimiter diagnostic

Actual operator HOST run `20261030T084824Z`: observer SHA256 `760D555C4DAA2720A1032FD032C957DC4D31FEEF21E9B6C3F412187A7DCF1FAE`; HOST/Guest isolation guards passed with zero Guest physical NICs. Read-only result remained `UNAVAILABLE_OR_INCONCLUSIVE/READ_ONLY_QUERY_FAILED` at `CONNECTION_AUDITPOL`; error `AUDITPOL_REPORT_SCHEMA_INVALID`, source line 41; parser saw header column count `1`, data rows `1`, and no Security-log query was attempted. The format cause remains unresolved: an unexpectedly plain-text header, alternate separator, encoding corruption or other native output must not be inferred as fact.

New observer (still read-only) validates comma, semicolon, tab or fullwidth comma CSV only when **every** data row matches a 5–7-column schema and the requested GUID is verified at ordinal column 4, then extracts inclusion at ordinal column 5. It also reports allowlisted/redacted report-shape signals: header/data delimiter, column count, text lengths, NUL presence and requested GUID presence. Original lines, computer name, audit policy values beyond normalized state, raw Security events and exception messages are never exported. If no unique valid schema exists, classification remains `UNAVAILABLE_OR_INCONCLUSIVE`. P0G3 does not change auditing, Security logging, VM configuration, WFP policy or networking. No production promotion; authorization remains `NOT_GRANTED`.

### 2026-10-30T08:52Z report-shape diagnostic and alternate-delimiter CI PASS

GitHub Actions [41029338116](https://github.com/KleeCat/claude-network-guard/actions/runs/41029338116) **SUCCESS**: 196 Python tests and approval/guardrail checks; Windows PowerShell 5.1 and PowerShell 7 native read-only `auditpol /get` smoke plus synthetic comma, semicolon, tab, fullwidth comma and unrecognized-format tests; Windows parser and read-only compile/link/import checks. Source is pinned: observer Git blob `8dcec0a7d67df8e254b5d95157a7b08b4764a34f`, SHA-256 `0A8CBA016D3554BC0AB16F27D9F9DAB3802D32EA8BC07B42143262D19823CB7E`, 24,199 bytes; HOST launcher blob `7fe57861834e412790f99b37150cca3fe3afc8dc`, SHA-256 `05419C1F0AC437414E6862E0F63855027C7A93D342A913750223FF4D41D371C6`, 17,371 bytes. CI has no access to the actual isolated Guest, so its native auditpol behavior does not prove the Guest output format. Next Guest run will preserve redaction and emit only bounded delimiter, size, NUL and GUID-presence shape counters. No audit-policy changes, WFP changes, security-log writes, network probes or VM mutations; production NO-GO and approval NOT_GRANTED. CI trigger restored to manual-only, PR #1 Draft and unmerged.


### 2026-10-30T08:54Z actual HOST/Guest: mixed CSV delimiters

Operator's read-only HOST run (`P0G3_RUN_TAG=20261030T085419Z`) verified immutable observer SHA-256 `0A8CBA016D3554BC0AB16F27D9F9DAB3802D32EA8BC07B42143262D19823CB7E` (24,199 bytes). The HOST and Guest isolation checks passed; guest physical NICs 0. `CONNECTION_AUDITPOL` still failed with `AUDITPOL_REPORT_SCHEMA_INVALID` at source line 114. Crucial new redacted evidence: header and data both have **6 columns**, the header uses `FULLWIDTH_COMMA`, data uses `COMMA`, first data row contains the requested GUID, no NUL characters. The parser incorrectly required a *single common delimiter*, yielding an inconclusive false schema rejection. It has **not** read Security-log metadata or Security events, and zeroed counters are defaults, not observations. Approval stays `NOT_GRANTED`, production NO-GO; no VM, audit, WFP or network mutations occurred.

The narrowly scoped next patch selects header and data delimiters independently, requiring a unique matching 5–7-column schema and consistent widths for **all** data rows, verifies the requested GUID at ordinal index 3 and parses only inclusion at index 4. Strict rejection remains for ambiguous/malformed CSV. Native read-only and Windows PowerShell 5.1/7 synthetic tests now include exactly this mixed 6-column scenario, reverse mixed separators and a malformed extra data row.


### 2026-10-30T08:57Z final mixed-delimiter parser CI — verified

The operator's actual 08:54Z read-only Guest report had **six FULLWIDTH_COMMA-separated header fields and six COMMA-separated data fields**, and the requested GUID was detected in the data. The prior parser's same-delimiter invariant was incorrect for this locale.

Final observer source Git blob `9f7ce91ebae8858db8a8c71c7b086d07bd135aac`, SHA-256 `F765698A754B4126D5DBD3C8284A5064DF59BA840D0FAECEA8EE7EC2BFB0EF3C`, **25,251 bytes**, pinned to immutable Git commit `ccac6fad5e552a99ef73b084fc53f8578d2b77cc`. HOST launcher SHA-256 `23A310DE72CDFAD2BD9805CCD54AD3914F37CA28076016EDE3DC4EEA6B839988`, **17,371 bytes**. The parser independently validates header and data delimiters, requiring a unique, matched 5–7-column schema and consistent widths across every data line; it parses the actual data delimiter using neutral headers, verifies the requested subcategory GUID and reads only inclusion-setting column.

GitHub Actions [41029825146](https://github.com/KleeCat/claude-network-guard/actions/runs/41029825146) **SUCCESS**. Ubuntu: **196/196** static, approval and repository-guard tests. Windows PowerShell 5.1/7: real **read-only** native `auditpol /get` smoke and synthetic exact Guest mixed-separator, reverse mixed, standalone separator and malformed-row cases; PowerShell parsing and MSVC read-only build/import checks passed. One-shot workflow trigger removed again, leaving `workflow_dispatch` only. PR #1 remains Draft and unmerged. Authorization `NOT_GRANTED`; production NO-GO; no audit policy, WFP, Security-log, network, VM or checkpoint writes. These CI results do not establish the actual Guest audit state; only a new user-executed HOST read-only observation can do that.
