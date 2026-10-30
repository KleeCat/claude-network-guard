# A750 P0G3 — Read-only existing Security-log WFP audit availability

**2026-10-30 JST. SEPARATE READ-ONLY OBSERVER AND HOST LAUNCHER DRAFTED. 189 STATIC/APPROVAL/REPOSITORY TESTS PASSED; WINDOWS POWERSHELL PARSE PASSED FOR BOTH SCRIPTS. HOST LAUNCHER SOURCE PIN IS BEING REVALIDATED AFTER COMMIT-REF CORRECTION. NOT RUN. No audit-policy, Security-log, WFP, VM or network changes are permitted.**

## Why P0G3 follows P0G2

The actual [P0G2 HOST/Guest result](A750P0G2-ACTUAL-HOST-GUEST-RESULT-2026-10-30.md) found WFP net-event collection enabled, keyword mask `0`, and zero records in the sampled 30-minute window. The documented mask `0` disables inbound multicast/broadcast collection only; it does not disable outbound or inbound-unicast event collection. P0G2 therefore establishes that the WFP net-event enumeration returned no existing records in that window, not that every WFP telemetry source is unavailable.

Microsoft documents a separate WFP audit channel in the Windows Security log. The relevant existing event IDs include 5152/5153 (packet drop/veto) and 5156/5157 (connection allowed/blocked). The associated audit subcategories are Filtering Platform Packet Drop and Filtering Platform Connection. [Microsoft: WFP auditing and logging](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging) · [Microsoft: Advanced Audit Policy Configuration](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration).

## Read-only scope

The Guest observer is `wfp_lab/A750P0G3-READONLY-SECURITY-WFP-AUDIT-AVAILABILITY.ps1`, Git blob `ce83b06d269e077903c3248fd57ee21596f93320`, SHA-256 `32783B26B4E71266786BEB7B41E22A2F3AFD3490582CF8398F61D4882B03DD0F`, 8,686 bytes. It:

- queries the current two audit subcategory states with `auditpol /get` by stable GUID only;
- queries the existing Security log and existing event IDs 5152, 5153, 5156 and 5157 for a bounded 30-minute window;
- examines typed EventData field presence for process/application, direction, source/destination, protocol, filter runtime ID and layer runtime ID;
- counts complete events and drop events with nonzero filter/layer runtime IDs;
- exports aggregate counts and policy states only; it does not export Application paths, process IDs, addresses, ports, raw XML or raw event payloads;
- reads at most 129 records so the 128-record cap can be detected and treated as inconclusive.

The HOST wrapper is `wfp_lab/A750P0G3-HOST-READONLY-SECURITY-WFP-AUDIT-PREFLIGHT.ps1`. It pins observer commit `b2db0a53843d029cc3232045c619eaf4e54d4072`, Git blob and SHA-256, verifies the disposable VM/disk/checkpoint/original-lab guard, obtains a Guest administrator credential, executes the observer as a bounded PowerShell Direct job, allowlists only summary output, closes/reopens the session for final Guest identity checks, and reruns the HOST isolation guard. It does not create files in the Guest.

## Important evidence limits

- This check does **not** run `auditpol /set`, `wevtutil sl`, change event log retention, enable auditing, change WFP options, or generate network traffic.
- If either audit subcategory is disabled, the observer reports that state; it does not enable it.
- If access is denied, the log is disabled, the audit policy cannot be parsed, the record cap is reached, or required fields are missing, the result remains unavailable/inconclusive.
- `AVAILABLE_FOR_FUTURE_CASE_REVIEW` means only that existing WFP audit records with the minimum typed fields exist. It is not target-specific and does not prove causal attribution.
- Microsoft notes that permitted-connection event 5156 may not contain an associated filter ID; for TCP, FilterID can be 0 unless certain conditions (such as UserID, AppID, Protocol or Remote Port) are used. Therefore the observer separately counts nonzero filter/layer IDs on drop events and never infers attribution from an allow record alone. [Microsoft: WFP auditing and logging](https://learn.microsoft.com/en-us/windows/win32/fwp/auditing-and-logging).
- Microsoft documents Filter Run-Time ID in 5152/5157 as a way to identify the filter that blocked a packet/connection, but that runtime ID is not a permanent identifier across changes. It must be interpreted only against the matching time-specific state. On Windows 11 and Windows Server 2022, 5152/5157 also include Filter Origin and Interface Index; P0G3 now counts their presence without exporting values. These fields can help distinguish a firewall rule from a default block filter, but still do not prove that a particular target process was affected. [Microsoft: Filter origin audit log](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation).

## CI and next step

The P0G3 static contracts are `test_a750p0g3_readonly_security_audit_contract.py` and `test_a750p0g3_host_launcher_contract.py`. CI run [40983056517](https://github.com/KleeCat/claude-network-guard/actions/runs/40983056517) passed 189 Ubuntu static/approval/repository tests and parsed both P0G3 PowerShell scripts on Windows Server 2022 without executing them. The observer source hash/length are pinned; the HOST launcher ref was corrected to the exact commit containing that observer and is being revalidated. No P0G3 run has occurred yet.

The A732 authorization manifest remains unchanged with `authorization.state=NOT_GRANTED`. P0G3 does not authorize an active WFP experiment, writer build, audit-policy change or production deployment.

**Status:** `P0G2_ACTUAL_RESULT=NO_USABLE_EXISTING_EVENTS`; `P0G3_OBSERVER_DRAFTED=True`; `P0G3_HOST_LAUNCHER_DRAFTED=True`; `P0G3_CI_STATIC_TESTS=189_PASS`; `P0G3_WINDOWS_PARSE=True`; `P0G3_OBSERVER_SOURCE_SHA256=32783B26B4E71266786BEB7B41E22A2F3AFD3490582CF8398F61D4882B03DD0F`; `P0G3_OBSERVER_SOURCE_BYTES=8686`; `P0G3_EXECUTED=False`; `AUDIT_POLICY_CHANGED=False`; `WFP_WRITES=0`; `NETWORK_PROBES=0`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
