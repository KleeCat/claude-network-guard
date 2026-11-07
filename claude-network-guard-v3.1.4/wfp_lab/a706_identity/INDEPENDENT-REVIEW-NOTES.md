# A7-06 isolated WFP behavior: independent review constraints

This document records the pre-execution constraints, source review and completed
offline review of the actual capture described below. The reviewer did not run
a Windows program, VM, compiler, network operation or Git command. The primary
agent performed the isolated native execution; this reviewer independently read
its raw text, binary receipts and frozen source/PE bytes.

## Evidence needed for the concrete claims

1. **Separate paths:** A/B/C begin with byte-identical V1 images. Baseline echo
   succeeds for all; with only A's exact AppID filter installed, A is rejected
   with a unique matching WFP drop while B and C still exchange an exact nonce.
   Record actual queried AppID bytes, not an executable role label.
2. **Actual parent and child:** A must both attempt its own TCP request and launch
   B. Preserve PID, process creation time, parent/child relation, actual image
   path, marker/hash and one raw result for each flow. A's failed request and B's
   successful request must be separate observations. A merely launching B does
   not prove that an A flow was restricted.
3. **Update under the same policy:** The writer remains the same instance and
   retains the same dynamic engine/session and A filter. A's exact path changes
   from V1 to V2 only after its old processes exit. File bytes must change while
   the full AppID bytes remain equal. Independently read the unchanged A filter
   ID, key and conditions before/after update and associate V2's actual rejection
   with that filter. Reinstalling the filter would not prove this claim.
4. **Explicit child coverage:** Add B's own exact AppID filter. B's own request
   and B when launched by A must now each be rejected and attributed to B's
   filter, while C remains healthy. A parent restriction is never assumed to be
   inherited by the child's file identity.
5. **Independent recovery:** Delete only the exact experiment objects. Verify
   their absence in a new process and obtain fresh successful A/B/C and branch
   flows. Do not replace recovery with an old baseline result.

## Minimal proposed matrix

| Policy/content phase | Standalone flows | One actual branch | Total |
|---|---|---|---:|
| Baseline V1 | A, B, C | A request followed by B child request | 5 |
| A-only V1 | A, B, C | A request followed by B child request | 5 |
| A-only, A now V2 | A, B, C | A request followed by B child request | 5 |
| A+B filters, A V2 | B, C | A request followed by B child request | 4 |
| Recovered, A V2 | A, B, C | A request followed by B child request | 5 |

This is the frozen matrix: 24 flows with 17 exact ACKs and seven attributed drops.
The independent replay recomputes cases 5, 8, 10, 13, 15, 17 and 18 as the denied
set, rather than trusting the native summary.

## Replay acceptance

- Raw text must have complete printable ASCII lines, a fixed schema, exact field
  sets, no duplicate keys, fixed cardinalities and policy-lifetime ordering.
- Every successful request must contain the run nonce and case ID, be received
  by the independent listener and have the exact matching ACK. Every failure
  must have no server receipt/ACK and one matching WFP classify-drop event with
  error 10013, actual AppID, IPv4 loopback addresses, TCP, both ports, timestamp,
  ALE layer, OUT direction, loopback bit and exact filter ID.
- A WFP event must not be reused for another case. Allowed cases must have no
  matching drop. Matching must not rely on a tag or the writer's declared result.
- Preserve the 24 exact 128-byte native result receipts and five exact 128-byte
  branch receipts, then bind them to emitted rows and launch chronology.
- Each standalone job accounts for one process; each branch job for two. Require
  exact assignment/membership, accurate process creation times, zero active
  processes, successful handle closure and no forced termination. A GUI subsystem
  helper prevents the diagnosed Windows console-host descendant from silently
  changing these counts; replay reads the actual PE subsystem.
- Host and guest wrappers independently establish the new guest VM ID, exact
  hostname, zero Hyper-V NICs, no physical/up adapter/default route, admin and BFE
  status, source/PE/transfer hashes, normal exit, off-state restoration and cleanup.
- Mutation controls must include forged inheritance, A-filter replacement during
  update, swapped caller/child version, changed raw AppID path, wrong B filter,
  a non-target drop, missing ACK/receipt/event, duplicate or moved records,
  remaining active process, stale Job identity, truncated receipt and false
  outer isolation/cleanup summary.

## Boundaries

Only fictional local files and IPv4 loopback TCP are considered. Empty embedded
PE certificate directories do not establish Authenticode or catalog trust.
No signed-publisher policy, actual Claude helper, SYSTEM service, external route,
IPv6, UDP or production protection is established by this matrix.

## Early source finding

The historical staging file `work/a704-ipc-live/harness/A704.cpp` still uses old
Enum1 and the pre-fix Job wait. The implementation must use the committed final
`wfp_lab/a704_ipc/CNG-WfpLab-A704-IPC.cpp`, which has Enum2 ABI assertions and closes
the exited process reference before bounded Job-zero polling. This difference
was reported to the implementation agent and primary before the new build.

## Frozen implementation review

The complete native source was independently read before execution. Its frozen
SHA-256 is `FC806D86863B2C6C22CEA0CF96516C138A3153E587F0F346EDEB9D1C73C3329D`.
The writer is 2,632,689 bytes with SHA-256
`DF7B76DFD55D53598532ADC213D1762BC9CBE0184D118AA999B51E2A217F2DE6`; the
upgrade is 2,574,399 bytes with SHA-256
`506859FC5A50CD7E00B76A0A2332B7AFB8C47159C2F92BA03C6E8DDE08F4E63B`.
The reviewer independently checked those hashes and both PE headers offline.
Both are AMD64 PE32+ executables with GUI subsystem and no embedded certificate
table. The implementation agent reported byte-identical strict double builds;
this reviewer did not invoke a compiler.

Two exception-cleanup issues identified during review were fixed before this
freeze: assignment failure now checks termination/wait results, and a child
created suspended is cleaned up through its retained exact process handle if
membership, image, hash or resume verification fails. Such a path cannot emit a
successful RESULT. The successful path accounts for one or two processes per
private root Job and zero active processes before closing the Job.

`job_terminated=0` is the native Job limit-violation termination statistic. It
must not be described as counting every exited process. The child membership
query proves membership in some Job; the no-breakaway launch plus the owned
root Job's exact total of two supports the inherited-Job conclusion. It is not
an independent child query against the writer's exact Job handle.

WFP event times are required inside the independently supervised flow-group
window. AppID, filter, layer, address, protocol, local and remote ports plus
unique event assignment identify the flow. The replay does not assume that
the WFP header clock has the precision of the helper's connect timestamps and
adds no arbitrary time padding.

The guest and host PowerShell wrappers were also read before execution. Their
CLI, stdin consent, guest ownership guard, nonce directories, V1/V2 copies,
29-entry raw archive, final five PE roles and restoration-before-absence order
agree with the native source. No execution-blocking scope issue was found in
that review. Wrapper verdicts alone are not accepted as behavioral evidence;
the parent must separately check the actual isolation, preserved VM/switch
snapshots, transfer hashes, normal exit and off-state restoration.

## Actual native capture accepted offline

On 2026-11-07 the strict replay accepted native nonce
`f075f8df6f9e46ce81a1aab8b088376c`, writer PID 4380, with the frozen source and
both actual returned PE hashes above. The native stdout SHA-256 is
`31E993057672CA1AACD4215D89C2A58FF6593FB7A5B1C3CCF55433D608B79957` and the
29-entry receipt archive SHA-256 is
`34DB263CA14ACE281427E6665791CBAE0BCBC0D9F2E2AE685C271E6F3DE0C949`.

| Phase | Actual flows | Exact nonce ACKs | Unique attributed drops |
|---|---:|---:|---:|
| Baseline V1 | 5 | 5 | 0 |
| A-only V1 | 5 | 3 | 2 |
| A-only, A updated V2 | 5 | 3 | 2 |
| A+B filters, A V2 | 4 | 1 | 3 |
| Recovered, A V2 | 5 | 5 | 0 |
| Total | 24 | 17 | 7 |

A's runtime filter ID remained **67449** across the update under the same writer
instance and dynamic session. A's full AppID bytes stayed equal while its actual
PE bytes changed from the frozen V1 to V2. B's explicit filter was **67450**.
A's own failed request and B's successful child request are independently
recorded in both A-only phases, including V2 A with V1 B. Once B's filter was
added, B's standalone request and actual child request were both rejected with
10013 and separate B-AppID witnesses. C succeeded in every phase. Recovery used
new A/B/C and parent/child processes after exact object/session absence.

All 24 helper instances bind PID and creation time to their 128-byte records;
the five branches additionally bind their parent/child graph records, actual
child versions/hashes and exit times. All 19 owned Jobs account for their exact
one/two processes, zero active processes and successful Job closure. The seven
denied cases 5, 8, 10, 13, 15, 17 and 18 each have one distinct IPv4 loopback TCP
ALE_AUTH_CONNECT_V4/OUT witness, with the actual AppID, both ports, filter ID,
time inside the supervised window, complete header flags, loopback bit and
reason 0. All five Enum2 observations terminated on a genuinely partial final
page; examined counts were 0, 2, 2, 3 and 0, respectively.

The actual-capture suite passed **11 test methods, no skips**. All **46 deliberate
native-evidence mutations** were rejected, including coherent A-filter
replacement, coherent B-child upgrade across text and binary, coherent wrong
AppID path, wrong-nonce ACK, raw nonce substitution and false enum exhaustion.
`native-review.json` and `native-tests.txt` preserve the detailed replay result
and real test output. This is inner native behavior acceptance; final VM
isolation, transport, collection restoration, protected-machine preservation
and disposable-VM cleanup remain separately verified by the primary agent.
