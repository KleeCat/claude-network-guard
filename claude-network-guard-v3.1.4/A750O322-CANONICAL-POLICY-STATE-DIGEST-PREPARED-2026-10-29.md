# A.7.50O322 actual PASS — canonical aggregate digest recorded

The O322 script was subsequently executed by the user. All six collection counts and canonical item-hash multisets passed, each per-section digest matched across snapshots, and the aggregate digest matched across both snapshots: `5AFC384A8E43B97DD2CBF4B437E5B46EC35575F782EF76AE5ACC5B1A872B2473`. `netevents` fingerprint matched O2; zero WFP writes/options writes/network probes; raw values remained Guest-local; final HOST guard passed. Full evidence and per-section hashes: [O322 actual result](A750O322-CANONICAL-POLICY-STATE-DIGEST-RESULT-2026-10-29.md).

The digest is only a canonical fingerprint of six policy-object collections plus the current read-only `netevents` option fingerprint. It is not a hash of every WFP runtime component. The approval manifest remains unchanged; do not populate `rollback.baseline_guest_wfp_state_hash` until the schema owner approves this meaning.

---

# A.7.50O322 — Canonical policy-object baseline digest from existing snapshots

**Historical preparation note; superseded by the actual PASS above.** O321 passed the six-collection canonical item-multiset comparison. O322 derives reproducible per-section and aggregate SHA-256 fingerprints from those same two existing Guest-local snapshots, plus the currently read-only `netevents` option fingerprint. It does not capture a new WFP state snapshot.

## 1. Why this step exists

The raw WFP XML hashes differ because the XML contains session/capture metadata. O31 localized the differences to `wfpstate/sessions/item/processid`, `wfpstate/sessions/item/sessionkey`, and `wfpstate/timestamp`. O321 then verified identical canonical item-content multisets for filters=498, providers=13, providercontexts=335, layers=99, callouts=90, sublayers=22. O322 emits a stable aggregate digest that can be considered as a candidate *canonical policy-object baseline fingerprint* for the later P0 review.

Do not label this digest as a hash of every byte or every runtime component of the full WFP state. It covers only the six listed policy-object collections and the current read-only `netevents` option fingerprint. The approval manifest must remain unchanged until the schema owner explicitly reviews whether this digest satisfies `rollback.baseline_guest_wfp_state_hash`.

## 2. Pinned O322 script

- [`wfp_lab/A750O322-HOST-CANONICAL-POLICY-STATE-DIGEST.ps1`](wfp_lab/A750O322-HOST-CANONICAL-POLICY-STATE-DIGEST.ps1)
- Git blob SHA-1: `d616d20a21145d574dd17738f338ec79b085fed3`
- SHA-256: `0AB99C77BF9F8A9E64E2764104D41D9735A6BE6BBDACB0C7DF68B310637A5DF4`
- File size: `16,085` bytes.

## 3. Safety and acceptance checks

- Pins both existing snapshots by exact SHA-256 and byte length.
- Requires exact collection counts: filters=498, providers=13, providercontexts=335, layers=99, callouts=90, sublayers=22.
- Recomputes per-section canonical hashes from sorted per-item hashes inside the Guest; emits only aggregate hashes/counts, never per-item hashes or raw values.
- Includes the currently read-only `netevents` option fingerprint and requires it to match the O2 fingerprint.
- Requires the two canonical aggregate digests to match and all per-item multiset checks to pass.
- Preserves the original failure evidence directory; requires zero Guest physical NICs and the exact expected Guest identity.
- No `netsh wfp show state`, no WFP write APIs, no `netsh wfp set options`, no network probes, and no VM configuration mutation. Final HOST isolation guard runs in `finally`.

## 4. Expected markers (not yet observed)

```text
A750O322_VERIFIED_HOST_LAUNCHER=True
A750O322_HOST_PREFLIGHT_PASSED=True
A750O322_POLICY_OBJECT_DIFF_BEGIN
A750O322_POLICY_OBJECT_DIFF_END
A750O322_EXPECTED_COLLECTION_COUNTS_MATCH=True
A750O322_POLICY_OBJECT_MULTISETS_EQUAL=True
A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL=True
A750O322_NO_WFP_POLICY_OR_OPTION_WRITES=True
A750O322_NO_NETWORK_PROBES=True
A750O322_RAW_XML_AND_VALUES_REMAIN_GUEST_ONLY=True
A750O322_HOST_GUEST_ISOLATION_UNCHANGED=True
A750O322_FINAL_HOST_GUARD_PASSED=True
A750O322_ANALYSIS_COMPLETED=True
A750O322_PRODUCTION_NO_GO=True
```

**Status:** `A750O321_POLICY_OBJECT_MULTISETS_EQUAL=True`; `A750O322_SCRIPT_PINNED=True`; `A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `P0_PREWRITE_REVIEW_PACKET_PREPARED=True`; `PRODUCTION_NO_GO=True`.
