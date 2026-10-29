# A.7.32 P0G1 — Read-only proposed GUID collision preflight

**ACTUAL HOST/GUEST PREFLIGHT PASSED; POWERSHELL 5.1 AND 7 SYNTHETIC REGRESSION PASSED.** This stage checks six proposed stable object GUIDs against the two already-captured Guest-local WFP state XML files. It does not inspect live WFP state, open a WFP engine, create/remove WFP objects, change options, run network probes, write Guest files, or mutate the VM. The check only establishes whether these GUID strings appear in the two pinned historical snapshots; the eventual writer must still perform an active-time collision preflight immediately before any approved write.

## Pinned script

- [`wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1`](wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1)
- Verified source commit: `5cc807a09fbbe24ede33e55abb80703682d72241`.
- Git blob SHA-1: `7fa498e0452ca65e64ff2d3660c3059e4b112834`
- SHA-256: `053CAE994851DD912FFF99BCC8571C1F26189CE60500FE021059AC7641D536C4`
- Size: `18,559` bytes.

The earlier 8,610-byte script (blob `6e4cab080a23c79a4b37d2a4e9ba3c20391fd0f8`) is superseded. Its `@($json | ConvertFrom-Json)` expression can wrap the entire GUID array into one element in Windows PowerShell 5.1, causing a single-GUID collision to be missed. Do not run the old pin. The new source assigns JSON parsing first, then enumerates the resulting value, and requires exactly six independently checked rows in both Guest and HOST. This compatibility issue is documented in the [PowerShell project](https://github.com/PowerShell/PowerShell/issues/3424) and was reproduced in the actual CI below.

## Actual HOST/Guest execution evidence

The operator ran the exact pinned launcher after validating the GitHub blob, byte size and SHA-256. The full output is recorded in [A750P0G1 actual HOST/Guest result](A750P0G1-ACTUAL-HOST-GUEST-RESULT-2026-10-29.md). All six proposed GUIDs had zero occurrences in each of the two expected hash-verified historical snapshots; both hashes were reverified after analysis. Guest build was 26300, physical NICs=0; target and non-target Probe hashes matched their expected values; original failure evidence was preserved; WFP engine was not opened; WFP policy/option writes=0; network probes=0; Guest files changed=0; final HOST/Guest isolation guard passed. This result closes the historical snapshot search only and does not replace a live collision query immediately before a future approved write.

## Actual synthetic regression evidence

[GitHub Actions run 40851936205](https://github.com/KleeCat/claude-network-guard/actions/runs/40851936205), job `123373306983`, completed **success** on the exact source commit above. Observed on 2026-10-29 18:44 JST:

| Runtime/check | Actual result |
|---|---|
| Windows PowerShell `5.1.20348.5756` | 101 checks passed; the original nested-array/missed-collision defect was reproduced |
| PowerShell `7.6.9` | 99 checks passed; both editions use the same corrected helper functions |
| A732 authorization + A73 repository tests | 146 Python unit tests passed; authorization still blocked |
| Test execution scope | Only AST-extracted pure functions and synthetic memory data; HOST script, Hyper-V, credentials, Guest and WFP were not invoked |

The two additional 5.1 checks demonstrate the old edition-specific bug. The workflow's one-shot exact-own-path trigger was removed in commit `f894885d98d429cbe86dda2b30689feaba635e8b`; subsequent runs are manual-only. Detailed evidence: [PS5.1 regression record](A750P0G1-PS51-REGRESSION-RESULT-2026-10-29.md). CI PASS is not a real Guest collision result.

## Exact read-only checks

- HOST: exact disposable VM UUID, Running state, exact current AVHDX path, zero VM adapters, DVD ejected, exact baseline checkpoint ID, original `CNG-WFP-Lab` Off with unchanged checkpoint ID and no connected switch. The same guard runs in `finally`.
- Guest: exact Hyper-V identity/build 26300, zero physical NICs, original A.7.50O failure evidence directory preserved.
- Snapshot 1 and 2 must match exact SHA-256 `291968CDA9DA82C67A7CB56E8DED0DF3818B0D62C397CFE5FA6EB834DA7D2579` and `34CAED4ADD9C93C0893482377C98EA98C0A1E32C8482EFC72B3769A288C20D48`, each 1,782,883 bytes.
- Target and non-target synthetic executables must still match their previously verified hashes; neither process may be running.
- It searches each proposed GUID string in each snapshot and returns only per-GUID occurrence counts, not raw XML or other policy values. Any occurrence fails closed.
- The searched byte buffers themselves must match the pinned SHA-256 and length before BOM-aware decoding. Disk hashes/lengths are rechecked after analysis.
- Guest and HOST each require exactly six uniquely identified rows with valid nonnegative integer counts and consistent Boolean absence flags; an empty or nested array cannot pass.
- It records Guest UTC/local time and timezone for the P0 evidence packet.
- Credential cancellation and session cleanup are inside nested `try/finally`; a terminating cleanup error still runs the final HOST guard. `PREFLIGHT_COMPLETED=True` is emitted only after successful final cleanup/guard.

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

## One operator action now required

Run this **single line in HOST administrator Windows PowerShell**, outside the Guest. It fetches the immutable CI-tested revision, verifies its Git blob, byte length and SHA-256, and writes only a new local HOST launcher directory before invoking the read-only preflight. The Guest-local administrator credential is entered at the local prompt; do not send the password back. The script checks that the Guest is already Running and all fixed isolation conditions hold; it does not change them automatically.

```powershell
& { $ErrorActionPreference='Stop'; $gh=(Get-Command gh.exe -ErrorAction Stop).Source; $api='repos/KleeCat/claude-network-guard/contents/claude-network-guard-v3.1.4/wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1?ref=5cc807a09fbbe24ede33e55abb80703682d72241'; $raw=@(& $gh api $api); if($LASTEXITCODE -ne 0 -or $raw.Count -eq 0){throw 'A750P0G1_ABORT_GITHUB_FETCH'}; $j=[string]::Join([Environment]::NewLine,[string[]]$raw) | ConvertFrom-Json -ErrorAction Stop; if($j.type -cne 'file' -or $j.encoding -cne 'base64' -or [string]$j.sha -cne '7fa498e0452ca65e64ff2d3660c3059e4b112834' -or $j.size -ne 18559){throw 'A750P0G1_ABORT_GITHUB_BLOB'}; $bytes=[Convert]::FromBase64String([string]$j.content); $sha=[Security.Cryptography.SHA256]::Create(); try{$digest=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')}finally{$sha.Dispose()}; if($digest -cne '053CAE994851DD912FFF99BCC8571C1F26189CE60500FE021059AC7641D536C4'){throw 'A750P0G1_ABORT_SHA256'}; $dir='D:\VSBT22\A750P0G1-OperatorLauncher-7fa498e0'; if(Test-Path -LiteralPath $dir){throw 'A750P0G1_ABORT_STAGE_ALREADY_EXISTS'}; New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null; $p=Join-Path $dir 'A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1'; [IO.File]::WriteAllBytes($p,$bytes); if((Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash -cne $digest){throw 'A750P0G1_ABORT_STAGED_HASH'}; Write-Host 'A750P0G1_VERIFIED_HOST_LAUNCHER=True'; & "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File $p; if($LASTEXITCODE -ne 0){throw 'A750P0G1_ABORT_PREFLIGHT_FAILED_NO_RETRY'} }
```

Return the complete output through `A750P0G1_PREFLIGHT_COMPLETED=True` and the final prompt. Expected data include `ProposedGuidCount=6`, `CollisionResultCount=6`, six separate GUID rows with zero occurrences in both snapshots, `SnapshotHashesReverifiedAfterAnalysis=True`, current Guest clock/timezone, the two EXE hashes and the final HOST guard. On failure, return the full error and do not rerun or delete the staging/evidence directories to force a pass. No O321/O322 rerun is required.

## Observed markers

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

**Status:** `A750O322_CANONICAL_POLICY_STATE_DIGESTS_EQUAL=True`; `A750P0G1_SCRIPT_PINNED=True`; `A750P0G1_PS51_SYNTHETIC_TESTS_PASS=True`; `A750P0G1_PS7_SYNTHETIC_TESTS_PASS=True`; `A750P0G1_ACTUAL_HOST_GUEST_PREFLIGHT_PASS=True`; `A732_AUTHORIZATION_NOT_GRANTED=True`; `PRODUCTION_NO_GO=True`.
