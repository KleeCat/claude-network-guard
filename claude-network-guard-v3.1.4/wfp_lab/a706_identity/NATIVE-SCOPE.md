# A7-06 fictional zero-NIC guest WFP fixture

This implementation was cross-compiled on Linux. Its implementation agent did
not execute a Windows program, WFP API, VM operation, registry change, audit
change or network request. The primary agent owns native execution and evidence.

All executable modes first require the exact guest token, computer name
`CNG-A706-LAB`, BIOS manufacturer/product Microsoft Virtual Machine, Windows
build 26300, an administrator token, and only software-loopback adapters. This
local guard complements independent host topology checks; it cannot establish
that the VM itself has no external switch or that the launcher is trustworthy.
Only the primary agent may establish the fresh zero-NIC guest boundary.

The guest run directory is exactly `C:\CNG-A706\<32-lowercase-hex-native-nonce>`.
The directory and its ancestors must be ordinary directories. All executable
images must be ordinary one-link files. Writer V1 remains at
`CNG-A706-Writer.exe`; Upgrade V2 stays at `CNG-A706-Upgrade.exe`. The launcher
copies Writer V1 to `CNG-A706-A.exe`, `CNG-A706-B.exe` and `CNG-A706-C.exe` before
execution. The native writer replaces only A with Upgrade V2 at the update
boundary, after all preceding roots and their child Jobs are empty and closed.
A and B/C image pins are verified against actual SHA-256 of the generated PE.

## Fixed matrix

| Phase | Case numbers | Processes / outcome |
|---|---|---|
| baseline | 0 A, 1 B, 2 C, 3 A-parent, 4 B-child | 5 ACK |
| a_only | 5 A, 6 B, 7 C, 8 A-parent, 9 B-child | A cases 5/8 drop; B/C ACK |
| a_updated | 10 A-V2, 11 B-V1, 12 C-V1, 13 A-V2-parent, 14 B-V1-child | A 10/13 drop; B/C ACK |
| ab_both | 15 B-V1, 16 C-V1, 17 A-V2-parent, 18 B-V1-child | B 15/18 and A 17 drop; C ACK |
| recovered | 19 A-V2, 20 B-V1, 21 C-V1, 22 A-V2-parent, 23 B-V1-child | 5 ACK |

There are 24 real TCP flows, 17 expected exact request/ACK exchanges, seven
expected WFP drops, 19 root Job executions and five actual parent/child branches.
Each parent performs its own real flow before launching B, including after the
parent's own flow returns WSAEACCES. The branch root's process exit code is the
parent's own flow exit code; the B child has separate raw Result and Graph
receipts and an independently checked child exit code.

## Policy and event evidence

The writer creates one dynamic WFP session and one nonce-specific sublayer,
then adds the A filter. Each filter matches exactly AppID + TCP + remote IPv4
127.0.0.1 + port 17806 at ALE_AUTH_CONNECT_V4, with BLOCK action. The A filter's
actual ID, key, AppID and all four conditions are independently read back before
and after A is replaced. The same dynamic engine/session stays open throughout;
adding B uses a transaction on that engine and never removes/re-adds A.
Session enumeration independently checks its GUID, dynamic flag and owning PID.
Closing this session removes only its two nonce-specific filters and sublayer;
independent absence reads check exact IDs, never names or all-product deletion.

Every phase enumerates native `FwpmNetEventEnum2`, including baseline/recovered.
The official x64 header/drop/event ABI sizes and field offsets are statically
asserted. Each rejected flow needs exactly one event matching AppID, both
addresses/ports, TCP, the writer's group time window, Filter ID, ALE layer,
outbound direction, loopback flag and zero reauthorization reason. A matching
drop for an allowed flow or duplicate assignment rejects the run. No arbitrary
time padding is added; raw connect intervals remain separately recorded within
the group window and are not assumed to have the same timestamp resolution as
WFP event headers.

The fixture only reads `COLLECT_NET_EVENTS`, requiring it enabled for the main
run. The guarded guest wrapper must snapshot the original 0/1 value, temporarily
enable only in this guest when necessary, restore in `finally`, and then invoke
a separate `--absence` process. That process reads the restored value without
requiring it enabled. The fixture never changes the option or audit policy.

## Process lifecycle and raw receipts

Each root starts suspended in a private unnamed KillOnClose Job. Exact Job
membership, the sole initial PID, the retained process handle's image path and
creation time are checked before Resume. Each parent creates B suspended,
checks the retained handle's path/creation time and observed membership in a
Job, then resumes it without a breakaway flag. Its Graph records the exact
child PID and handle-derived identity. The branch child membership observation
alone means membership in some Job; same-Job inheritance is supported separately
by reviewed no-breakaway creation and the root's exact Job total of two.

Normal success requires the original root handle to exit, its process reference
to close, all Job activity to reach zero, cumulative total exactly one or two,
no limit-triggered terminations and a successful Job handle close. Post-creation
exceptions clean up only the exact retained owned process handle with checked
Terminate/Wait results, then fail the entire run. No failed path emits RESULT.

Raw little-endian receipts, all exactly 128 bytes:

- Result `case-N.bin`: `<7I2H4Q32s32s>` = magic `0xa7060001`, case, PID,
  actual parent PID, compiled version marker, exit code, native error, local
  port, remote port, creation/connect-start/connect-end/flow-finish FILETIME
  ticks, actual image SHA-256 bytes, nonce ASCII bytes.
- Graph `branch-N.bin`: `<8I3Q32s32s2I>` = magic `0xa7060002`, parent case,
  child case, parent PID, child PID, child exit, parent version, child version,
  parent creation/child creation/child exit ticks, handle-path-verified child
  image SHA-256, nonce, observed Job membership=1, actual path verified=1.

The writer produces strict ASCII `A706 TAG key=value` lines. The independent
reviewer owns the parser and does not accept the writer's RESULT counters alone.
All successful server requests/replies are logged as full hex. Missing or
unexpected raw receipts, wrong nonces/versions, stale PID identity, changed file
content, job residue or inaccurate event evidence reject the run.

## CLI and output cardinality

Set `CNG_A706_GUEST=A706_ZERO_NIC_ISOLATED_GUEST` only inside the precise guest.
Then invoke Writer with `--run NONCE` and provide exactly one stdin line:

```text
A706 APPID POLICY ISOLATED GUEST ONLY
```

The launcher captures raw stdout/stderr. Expected main stdout tags:
START 1, APP 5, LISTENER 1, FILTER 5, SESSION 4, ROOT 19, BRANCH 5,
CASE 24, EVENT 7, ENUM 5, UPDATE 1, ABSENT 3, RESULT 1. APP stages are initial
A/B/C, before_update A, updated A. FILTER stages are after_a A,
before_update A, after_update A, after_b_a A, after_b_b B. SESSION stages are
after_a, before_update, after_update, after_b. ABSENT stages are preflight,
after_close and final; `session=1` means absence was checked successfully.

`--absence NONCE` is a separate process after option restoration. Its complete
stdout is two lines with no other tags:

```text
A706 ABSENT stage=failure_recheck sublayer=1 filters=2 session=1
A706 COLLECTION recheck=0
```

The final value can be 0 or 1 and must equal the wrapper's recorded original.
Writer and all helpers must have empty stderr in a complete successful sample.

## Build and limitations

`build_fixture.py` cross-builds each version twice under strict MinGW warnings,
compares resulting bytes, then independently reads AMD64/PE32+/GUI subsystem
and an empty embedded certificate table. Build flags omit a timestamp and use
ASLR/NX flags, static runtime linking and `-mwindows`; no produced PE is executed
by the build script. No signature/publisher trust test is claimed, and absence
of an embedded certificate does not establish catalog signature trust.

This fixture tests fictional IPv4 loopback TCP WFP behavior in one guest. It
cannot validate real Claude/Cowork/Code, SYSTEM services, real update paths,
IPv6/UDP/QUIC, general hostile-process isolation, publisher policy, or production
protection. Those retain their separate verification requirements.

Primary API references:

- [FWPM_SESSION0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0)
- [Job accounting](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information)
- [FWPM_NET_EVENT_HEADER2](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_header2)
- [FWPM_NET_EVENT_CLASSIFY_DROP2](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_net_event_classify_drop2)
