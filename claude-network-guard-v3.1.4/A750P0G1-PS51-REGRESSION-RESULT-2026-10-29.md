# A750 P0G1 — Actual PowerShell 5.1/7 regression result

**2026-10-29 JST. CI COMPLETED/SUCCESS. Actual HOST/Guest preflight subsequently PASSED.**

The continuation reviewed all three supplied session exports, including the later branch omitted by session 2's `current_node`, and reconciled them with remote `main` at `cb426f441a24f2b9b8b3a7dd2a22a5860900a017`. O322 had already been recorded remotely. The next existing P0G1 script had a real Windows PowerShell 5.1 false-negative path and was repaired before an operator command was provided.

## Failure and correction

The earlier script parsed the six-entry JSON array with `@($json | ConvertFrom-Json)`. In Windows PowerShell 5.1, `ConvertFrom-Json` emits that array as a single pipeline object; the loop could therefore search a concatenation of six GUIDs instead of six individual GUIDs. A real occurrence of one GUID was missed. The [PowerShell project's original issue](https://github.com/PowerShell/PowerShell/issues/3424) describes the enumeration behavior; [the later discussion](https://github.com/PowerShell/PowerShell/issues/15280) identifies the change in PowerShell 7.

The corrected script assigns the parse result before enumerating it, validates exactly six unique fixed Name/GUID pairs, and independently validates all six result rows in Guest and HOST. Counts must be nonnegative integers and absence flags must be actual consistent Booleans. The search decodes only the byte buffers whose exact hashes were verified; disk hashes are rechecked after analysis. Credential cancellation is inside `try/finally`, session cleanup has its own nested `finally`, and overall completion is reported only after the final HOST guard succeeds.

## Immutable tested sources

| Artifact | Git blob | SHA-256 | Bytes |
|---|---|---|---:|
| `wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1` | `7fa498e0452ca65e64ff2d3660c3059e4b112834` | `053CAE994851DD912FFF99BCC8571C1F26189CE60500FE021059AC7641D536C4` | 18,559 |
| `test_a750p0g1_guid_preflight.ps1` | `95e3305c2ac71b43ff8c1c934596f4f475e0d1fc` | `B66973AED40328563034C641B3E0AD26459DC232BD30E0287D110916CB1846C1` | 13,344 |

Tested commit: [`5cc807a09fbbe24ede33e55abb80703682d72241`](https://github.com/KleeCat/claude-network-guard/commit/5cc807a09fbbe24ede33e55abb80703682d72241).

## Actual Actions evidence

- [Run `40851936205`](https://github.com/KleeCat/claude-network-guard/actions/runs/40851936205), job `123373306983`, returned `completed / success`.
- Hosted runner: `windows-2022`, Windows Server 2022 build `20348`; this is not the user's Windows 11 Guest.
- Observed test log interval: 2026-10-29 **18:44:25–18:44:32 JST** (09:44:25–09:44:32 UTC).
- Windows PowerShell `5.1.20348.5756`: **101 checks passed**, including the original missed-collision counterexample.
- PowerShell `7.6.9`: **99 checks passed** using the same corrected helpers; the two legacy-behavior checks are 5.1-specific.
- A732/A73: **146 Python unit tests passed**. The stale manifest reference in the test was corrected to the actually observed manifest; the manifest and gate were not edited.

Selected actual log markers:

```text
A732_SAFE_DEFAULT_STATUS=BLOCKED_PENDING_PREFLIGHT
A732_MISSING_PREFLIGHT_FACTS=18
P0G1_MANIFEST_NOT_GRANTED=True
P0G1_TEST_ENGINE=5.1.20348.5756
A750P0G1_LEGACY_JSON_WRAPPING_REPRODUCED=True
A750P0G1_PURE_IN_MEMORY_TESTS_PASSED=101
P0G1_TEST_ENGINE=7.6.9
A750P0G1_PURE_IN_MEMORY_TESTS_PASSED=99
A750P0G1_HOST_SCRIPT_NOT_EXECUTED=True
A750P0G1_NO_HYPERV_OR_WFP_OR_NETWORK_OR_CREDENTIAL_OPERATIONS=True
P0G1_GUEST_PREFLIGHT_NOT_RUN=True
```

The PowerShell tests parse the HOST script as data, extract only six allowlisted pure function definitions, and exercise in-memory JSON, XML strings and byte buffers. They never invoke or dot-source the full HOST script, load Hyper-V, ask for credentials or connect to a Guest. Tests cover each GUID separately in both snapshots, missing/extra/duplicate/nonscalar input and result entries, false absence claims, UTF-8/UTF-16LE BOM decoding, and cleanup/guard ordering. `git diff --exit-code` passed after testing.

The exact-own-workflow-path push trigger was only used to queue this synthetic run. It was removed immediately afterward in [`f894885d98d429cbe86dda2b30689feaba635e8b`](https://github.com/KleeCat/claude-network-guard/commit/f894885d98d429cbe86dda2b30689feaba635e8b). The resulting workflow is manual-only; the tested preflight and test bytes are unchanged by that trigger-only commit.

## Actual HOST/Guest preflight follow-up

After this CI run, the operator ran the pinned HOST launcher and supplied the complete successful output. See [A750P0G1 actual HOST/Guest result](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md). The six fixed GUIDs each had zero occurrences in both hash-verified snapshots; hashes were reverified after analysis; target/non-target Probe hashes matched; Guest physical NICs=0; WFP engine remained unopened; policy and option writes=0; network probes=0; Guest files changed=0; original failure evidence was preserved; and the final HOST guard passed. This does not imply a live WFP collision query has occurred or that active experiment authorization exists.

## Authorization and interpretation

Manifest blob remains `177720f9a90addf2fb973d5d5367cced16152df7`, SHA-256 `2A870581C44C2C86ACE1318EFF9B5E72CBC7F8147097719A1CADA1DCEA28ED34`. Its authorization is still `NOT_GRANTED`; explicit permission and automatic execution remain false. Gate SHA-256 remains `DD99593FD8953C30962A20D44015D28CFAADD7B6A7BD5E8742F124577327DF04`. Original FIX11 SHA-256 remains `FC56C2F6D2D28B001615EAF2375ABD5C8A5395D31968D6EFE0C68789309E6596`.

CI proves the corrected pure checking logic in the two tested runtimes. The subsequent operator run provides actual Guest evidence that the proposed GUIDs are absent from the two pinned historical snapshots and that HOST/Guest isolation guards passed. It does **not** prove absence from live WFP state at future write time, nor authorize any active WFP experiment.

**Status:** `PS51_SYNTHETIC_PASS=True`; `PS7_SYNTHETIC_PASS=True`; `LEGACY_FALSE_NEGATIVE_REPRODUCED=True`; `MANIFEST_UNCHANGED=True`; `ACTUAL_HOST_GUEST_PREFLIGHT_PASS=True`; `WFP_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
