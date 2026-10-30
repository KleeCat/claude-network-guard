# A750 P0G2 — Actual HOST/Guest read-only event-availability result

**2026-10-30 JST. ACTUAL READ-ONLY RUN COMPLETED. No WFP policy/option writes, no network probes, no active experiment, production NO-GO.**

## Run identity

| Field | Observed value |
|---|---|
| HOST launcher | `wfp_lab/A750P0G2-HOST-READONLY-EVENT-AVAILABILITY-PREFLIGHT.ps1` |
| HOST launcher Git blob | `3186fb2b7142280e63dae38043b10f139e368376` |
| HOST launcher SHA-256 | `7F378DE436EB6E2800F8F78CA344B57528216A05ECA4EA3ADBD1E5C41879EFE3` |
| HOST run tag | `20261030T004043Z` |
| Observer artifact run | `40875904119` |
| Observer executable SHA-256 | `C2F303C81983AB58722B6D1AADD2502EC4D05DBA321EF507370D90AF8FF72551` |
| Guest executable SHA-256 | Same as verified artifact |
| Guest computer/build | `DESKTOP-PKUS0NG` / `26300` |
| Guest timezone | `China Standard Time` |
| Guest UTC at preflight | `2026-10-30T00:40:51.5396630Z` |
| Guest physical NICs | `0` |

## Actual observer result

| Field | Observed value |
|---|---|
| Classification | `NO_USABLE_EXISTING_EVENTS` |
| Reason | `NO_EXISTING_EVENT_MATCHED_REQUIRED_TYPED_FIELDS` |
| WFP event collection enabled | `true` |
| `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` | `0` |
| Window length | 1,800 seconds |
| Window UTC start | `2026-10-30T00:10:52.324Z` |
| Window UTC end | `2026-10-30T00:40:52.324Z` |
| Events enumerated | `0` |
| Classify-drop / classify-allow records | `0 / 0` |
| Complete correlatable / target / non-target events | `0 / 0 / 0` |
| Malformed/incomplete records | `0` |
| Enumeration truncated | `false` |
| WFP API cleanup | `true` |
| Raw event fields exported | `false` |
| WFP policy writes | `0` |
| WFP option writes | `0` |
| Network probes | `0` |
| Attribution proved | `false` |

## HOST/Guest post-run invariants

- `P0G2_FINAL_GUEST_GUARD_PASSED=True`
- `P0G2_FINAL_HOST_GUARD_PASSED=True`
- `P0G2_HOST_GUEST_GUARD_PASSED=True`
- `P0G2_PREFLIGHT_COMPLETED=True`
- `P0G2_PRODUCTION_NO_GO=True`
- Observer stdout SHA-256: `C3EAA11C0A45B2BB3499852FC651A518D77C1175B3D49FD9FAF53136D0AA3E09`
- Observer stderr SHA-256: `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`

## Interpretation and limits

This is a successful bounded read-only execution whose result is **no usable existing event evidence in the sampled 30-minute window**. It is not a WFP attribution result and is not evidence that the WFP event subsystem is globally unavailable.

The keyword mask value `0` is the documented default. Microsoft documents that it disables collection of inbound multicast and inbound broadcast events; the default event-collection profile still collects outbound events and inbound unicast events. Thus mask `0` alone does not explain the absence of records and must not be described as “event collection disabled.” No option was changed in this run. See [Microsoft: FwpmEngineSetOption0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginesetoption0) and [Microsoft: FwpmEngineGetOption0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmenginegetoption0).

The observer currently enumerates existing net events and classifies the two classify event kinds it understands. Because the API returned zero records for the complete bounded window, this run cannot establish whether other WFP event kinds were present, whether target-specific events would be emitted under a future case, or whether any filter caused a future outcome. No synthetic traffic was generated to answer those questions.

## Next safe work

1. Keep this result immutable and link it from the P0G2 design and pre-write packet.
2. The separate [P0G3 Security-log audit availability observer](A750P0G3-SECURITY-AUDIT-AVAILABILITY-DESIGN-2026-10-30.md) and HOST launcher are now source-pinned and validated. The next human action is one guarded read-only P0G3 HOST run; it will not change audit policy, Security log settings, WFP, or generate traffic.
3. Continue writer-only source review in a separate not-ready branch of work. Do not remove the compile barrier, compile/link/run writer mode, change diagnostics, generate traffic, or edit the approval manifest.
4. The approval manifest remains `authorization.state=NOT_GRANTED`; this result does not authorize an active WFP experiment.

**Status:** `P0G1_ACTUAL_PASS=True`; `P0G2_ACTUAL_RUN_COMPLETED=True`; `P0G2_RESULT=NO_USABLE_EXISTING_EVENTS`; `P0G2_EVENTS_ENUMERATED=0`; `P0G2_COLLECTION_ENABLED=True`; `P0G2_KEYWORD_MASK=0_DEFAULT_INBOUND_MCAST_BCAST_OFF=True`; `P0G2_API_CLEANUP=True`; `P0G2_HOST_GUEST_FINAL_GUARDS=True`; `WFP_POLICY_WRITES=0`; `WFP_OPTION_WRITES=0`; `NETWORK_PROBES=0`; `ATTRIBUTION_PROVED=False`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
