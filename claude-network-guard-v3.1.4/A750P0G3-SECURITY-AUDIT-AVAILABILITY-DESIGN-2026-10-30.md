# A750 P0G3 — Read-only existing Security-log WFP audit availability

**2026-10-30 JST. FOLLOW-UP REVIEW FOUND AND CORRECTED THE AUDITPOL CSV INCLUSION-COLUMN SELECTION BEFORE HOST EXECUTION. Corrected observer and launcher are source-pinned on a review branch; revalidation is pending. No audit-policy, Security-log, WFP, VM or network changes are permitted.**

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

The P0G3 static contracts are `test_a750p0g3_readonly_security_audit_contract.py` and `test_a750p0g3_host_launcher_contract.py`. The earlier CI run [40984632333](https://github.com/KleeCat/claude-network-guard/actions/runs/40984632333) validated the pre-correction source (189 Ubuntu static/approval/repository tests and Windows Server 2022 parser checks); it does not validate the corrected inclusion-column parser. A new regression assertion was added to reject use of the final CSV column (exclusion setting) and require index 4 (inclusion setting) plus the GUID column at index 3. Corrected-source CI and Windows PowerShell parser revalidation are pending. The approval gate remains blocked with 18 missing preflight facts and explicit human review is not automatic. No P0G3 run has occurred.

The A732 authorization manifest remains unchanged with `authorization.state=NOT_GRANTED`. P0G3 does not authorize an active WFP experiment, writer build, audit-policy change or production deployment.

**Status:** `P0G2_ACTUAL_RESULT=NO_USABLE_EXISTING_EVENTS`; `P0G3_OBSERVER_DRAFTED=True`; `P0G3_HOST_LAUNCHER_DRAFTED=True`; `P0G3_PREVIOUS_CI_RUN=40984632333_PRE_CORRECTION`; `P0G3_CORRECTED_CI_PENDING=True`; `P0G3_OBSERVER_SOURCE_SHA256=FF79171E7AE7F9BBF9C67A8F9D877B02B85AA3A995C6696358F1CC3CE6651CA3`; `P0G3_OBSERVER_SOURCE_BYTES=10286`; `P0G3_HOST_LAUNCHER_SHA256=5FBFEF6379D1D45B040AE5D0055EF637735DC7595EB5F54C6355DEFC944C2251`; `P0G3_HOST_LAUNCHER_BYTES=12673`; `P0G3_EXECUTED=False`; `AUDIT_POLICY_CHANGED=False`; `WFP_WRITES=0`; `NETWORK_PROBES=0`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
