# A.7.32 P0G1 — Read-only proposed GUID collision preflight

**PREPARED / NOT RUN.** This stage checks six proposed stable object GUIDs against the two already-captured Guest-local WFP state XML files. It does not inspect live WFP state, open a WFP engine, create/remove WFP objects, change options, run network probes, write Guest files, or mutate the VM. The check only establishes whether these GUID strings appear in the two pinned historical snapshots; the eventual writer must still perform an active-time collision preflight immediately before any approved write.

## Pinned script

- [`wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1`](wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1)
- Git blob SHA-1: `6e4cab080a23c79a4b37d2a4e9ba3c20391fd0f8`
- SHA-256: `9054A183405C0B0B05986682390A6F983876AE71A1A14AD6F8C24F593FB23EE0`
- Size: `8,610` bytes.

## Exact read-only checks

- HOST: exact disposable VM UUID, Running state, exact current AVHDX path, zero VM adapters, DVD ejected, exact baseline checkpoint ID, original `CNG-WFP-Lab` Off with unchanged checkpoint ID and no connected switch. The same guard runs in `finally`.
- Guest: exact Hyper-V identity/build 26300, zero physical NICs, original A.7.50O failure evidence directory preserved.
- Snapshot 1 and 2 must match exact SHA-256 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579` and `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`, each 1,782,883 bytes.
- Target and non-target synthetic executables must still match their previously verified hashes; neither process may be running.
- It searches each proposed GUID string in each snapshot and returns only per-GUID occurrence counts, not raw XML or other policy values. Any occurrence fails closed.
- It records Guest UTC/local time and timezone for the P0 evidence packet.

## Proposed GUID set (draft only)

| Object | Proposed GUID |
|---|---|
| Provider | `A7503220-7A32-4D00-8000-000000000001` |
| Sublayer | `A7503220-7A32-4D00-8000-000000000002` |
| IPv4 address filter | `A7503220-7A32-4D00-8000-000000000011` |
| IPv4 port filter | `A7503220-7A32-4D00-8000-000000000012` |
| IPv4 protocol filter | `A7503220-7A32-4D00-8000-000000000013` |
| IPv6 filter | `A7503220-7A32-4D00-8000-000000000014` |

These identifiers are proposals, not active WFP objects and not approved write scope. A zero-count result does not prove they remain free at a later time; the eventual writer must recheck current state before writes.

## Expected markers (not yet observed)

```text
A750P0G1_VERIFIED_HOST_LAUNCHER=True
A750P0G1_HOST_PREFLIGHT_PASSED=True
A750P0G1_READONLY_PREFLIGHT_BEGIN
A750P0G1_READONLY_PREFLIGHT_END
A750P0G1_PROPOSED_GUIDS_ABSENT_FROM_BASELINE=True
A750P0G1_NO_WFP_POLICY_OR_OPTION_WRITES=True
A750P0G1_NO_NETWORK_PROBES=True
A750P0G1_GUEST_FILES_UNCHANGED=True
A750P0G1_HOST_GUEST_ISOLATION_UNCHANGED=True
A750P0G1_FINAL_HOST_GUARD_PASSED=True
A750P0G1_PREFLIGHT_COMPLETED=True
A750P0G1_PRODUCTION_NO_GO=True
```

**Status:** `A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL=True`; `A750P0G1_SCRIPT_PINNED=True`; `A750P0G1_WINDOWS_EXECUTION_NOT_RUN=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
