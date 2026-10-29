# A.7.50O322 — ACTUAL PASS: canonical policy-object state digest

**2026-10-29 JST. ACTUAL USER-RUN COMPLETED.** The pinned O322 script ran against the same two pre-existing Guest-local WFP XML snapshots. Exact counts and item-multiset guards passed; both canonical aggregate digests matched; the final HOST/Guest isolation guard passed.

## 1. Exact snapshot inputs

- Snapshot 1 SHA-256: `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579`.
- Snapshot 2 SHA-256: `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`.
- Both snapshots: `1,782,883` bytes. The historical output field `SnapshotBytesEqual=True` compares file **lengths only** (`$one.Bytes -eq $two.Bytes`); it does not compare their byte contents. Their raw SHA-256 values above differ. The original pinned script and observed output are preserved unchanged.
- Guest Windows build `26300`; Guest physical NICs `0`.

## 2. Per-collection canonical section digests

| Collection | Items in each snapshot | Canonical SHA-256 (snapshot 1 = snapshot 2) |
|---|---:|---|
| `filters` | 498 | `5F65676CDE847B21121F0C825638A43A1E659C6FF86FB69E14DBFDB1F79AFB47` |
| `providers` | 13 | `F1B4159C43E10FE3C449FE8254BD8EE339EFE152D766705E27FBAB772F00CE10` |
| `providercontexts` | 335 | `5CB42C5A3D0D5AC3FD9938B050C81669B56471C83ABA6DF155D19A48BAB20983` |
| `layers` | 99 | `B8C1D33DFEB47F47E8D5887E311976ECF3B9503E5E358792037CD65B501169BB` |
| `callouts` | 90 | `6516C5AF9A0F818826200B65EDB7E02F40C9E0B20C1C54C44F0DD143A0730E01` |
| `sublayers` | 22 | `A419832F0384D504722379CDBB94C04A25DBEC6E0834D375042B0FD38FB047BD` |

Every section reports `SectionDigestsEqual=True`; every section's `ChangedItemHashOccurrences=0`. `ExpectedCollectionCountsMatchA750O3=True` and `AllPolicyCollectionItemMultisetsEqual=True`.

## 3. Aggregate fingerprint

- `netevents` option fingerprint: `4DB168AFF90D8EA7F980CC6A2F267B458B98009A73E57FC937D63AA5B6B71E25`; matches O2.
- Canonical policy-object state digest, snapshot 1: `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`.
- Canonical policy-object state digest, snapshot 2: `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`.
- `CanonicalPolicyObjectStateDigestsEqual=True`.

## 4. Safety and interpretation

- Original A.7.50O failure directory exists; raw XML and raw item values were not exported.
- WFP policy writes=0; WFP option writes=0; network probes=0.
- `A750O322_HOST_GUEST_ISOLATION_UNCHANGED=True`; `A750O322_FINAL_HOST_GUARD_PASSED=True`.

The digest is a deterministic fingerprint of the six canonical policy-object collection digests plus the current read-only `netevents` option fingerprint. It is **not** a byte-for-byte hash of all WFP runtime state and must not be silently substituted into `rollback.baseline_guest_wfp_state_hash` until the schema owner explicitly accepts this narrower meaning. The approval manifest remains unchanged and unauthorized.

Repository-side verification on 2026-10-29 recomputed the aggregate from the six reported `section|count|SHA256` rows in their original order, followed by `netevents|SHA256`, joined with LF and hashed as UTF-8. The result matches `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`. This checks aggregate serialization against the user-returned evidence; the Guest-local raw XML was not available for a new per-object recomputation. Both aggregates use the same current option fingerprint, so they do not independently measure the option at the two earlier capture times. A future experiment still needs a fresh immediate baseline and recovery measurement.

## 5. Script identity

- Script: [`wfp_lab/A750O322-HOST-CANONICAL-POLICY-STATE-DIGEST.ps1`](wfp_lab/A750O322-HOST-CANONICAL-POLICY-STATE-DIGEST.ps1)
- Git blob SHA-1: `d616d20a21145d574dd17738f338ec79b085fed3`
- SHA-256: `0AB99C77BF9F8A9E64E2764104D41D9735A6BE6BBDACB0C7DF68B310637A5DF4`
- Size: `16,085` bytes.

**Actual status:** `A750O322_EXPECTED_COLLECTION_COUNTS_MATCH=True`; `A750O322_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL=True`; `A750O322_NO_WFP_POLICY_OR_OPTION_WRITES=True`; `A750O322_NO_NETWORK_PROBES=True`; `A750O322_RAW_XML_AND_VALUES_REMAIN_GUEST_ONLY=True`; `A750O322_FINAL_HOST_GUARD_PASSED=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
